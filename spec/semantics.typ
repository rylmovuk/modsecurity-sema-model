#import "@preview/lovelace:0.3.1": *

#set document(
  title: "ModSecurity Semantics, revision",
  date: datetime(year: 2026, month: 11, day: 18),
)
#set page(paper: "a4", margin: 2.5cm, numbering: "1")
#set text(size: 11pt)
#set par(justify: true)
#set heading(numbering: "1.1.")
#show figure.where(kind: "algorithm"): set figure(supplement: [Algorithm])
#show figure.where(kind: "algorithm"): it => { set align(left); it }

// --- notation -------------------------------------------------------------
#let Parse = math.op("Parse")
#let Transform = math.op("Transform")
#let Match = math.op("Match")
#let Apply = math.op("Apply")
#let Admit = math.op("Admit")
#let act(s) = math.sans(s)
#let fn(s) = smallcaps(s)
#let inst(p) = $#p chevron.l t, s chevron.r$

#let chg(id) = box(inset: (x: 2pt), outset: (y: 2pt), radius: 2pt,
  fill: rgb("#e8eefc"), text(size: 0.75em, fill: rgb("#1f4fb4"), weight: "bold", id))
#let n(x) = align(right, str(x))
#let new(body) = block(stroke: (left: 2pt + rgb("#1f4fb4")), inset: (left: 8pt, y: 2pt), body)

#align(center)[
  #text(size: 17pt, weight: "bold")[ModSecurity Semantics] \
  #v(2pt)
  #text(size: 12pt)[Modeling the Core Rule Set with a minimal algorithm] \
  #v(6pt)
  #text(size: 10pt)[
    Checked against ModSecurity v2.9.15 (Apache httpd 2.4.69) \
    running the OWASP Core Rule Set v4.30.0, November 2026.
  ]
]

#v(1em)

#block(inset: (x: 1.5em))[
  #set text(size: 10pt)
  *Goal of this revision.*  We extend the original algorithm, focusing on
  the specific goal of modeling ModSecurity v2 running the OWASP Core
  Rule Set (CRS) in a fixed configuration. The revision adds to the
  original document as little as possible, in three ways:
  + A construct the CRS does not use, or uses in a way that changes neither
    which rules match, nor in which order, nor the decision, is left out
    (Section 3).
  + A construct whose effect is fixed by the configuration, or that can be
    expressed with ordinary rules, is compiled away when the configuration is
    translated into a policy (Section 2). The paranoia level is the main
    example: with a fixed level, all of the CRS's `skipAfter` gating is
    resolved before any transaction.
  + What is left gets the smallest addition to the algorithm that covers how
    the CRS uses it (Section 1, tags #chg[X1]–#chg[X4]).

  The model is *correct* for a transaction when it takes the same decision
  as ModSecurity (allowed or denied, and if denied, in which phase and by
  which rule chain) and when the rules that match are the same, in the same
  order. The contents of the state, and evaluations of rules that do not
  match, may differ. Differences found by testing are decided case by case:
  either the model is refined or the difference is tolerated (Section 4).
]

= ModSecurity Semantics

// In the following, we use lowercase letters to represent syntactic elements and
// the corresponding uppercase letters to denote sequences of those elements. We
// use the symbol $in$ to denote that an element belongs to a sequence, e.g., we
// write $r in R$ to denote that $r$ occurs in $R$. We use $epsilon$ to denote the
// empty sequence and use square brackets to access an element through its
// position, e.g., $R[i]$ stands for the $i$#sym.hyph.nobreak\th element of $R$.

We formalize the ModSecurity logic associated with the filtering of HTTP
requests and responses. Each HTTP transaction, i.e., a pair including an HTTP
request and its corresponding response, is analyzed by ModSecurity to
determine whether it should be allowed or denied, according to a security
policy. If the request in the transaction is denied, it does not reach the
server and no response is generated; if a response is denied after being
generated, it is not delivered to the client. Policy enforcement happens in
phases. ModSecurity has four phases corresponding to the receipt of HTTP
request headers, HTTP request bodies, HTTP response headers, and HTTP response
bodies respectively; a fifth phase may be used for logging purposes after the
transaction and is not included in our semantics. ModSecurity may read from
and update an internal state during policy enforcement. State information is
not persisted across different transactions. We model the state as a mapping
$s = {k_1 |-> v_1, ..., k_n |-> v_n}$ from keys to values.

#new[
  Besides the transaction variables (`TX`), the state holds a few entries that
  effects write and #fn[Parse] reads #chg[X3]: the settings that rules may
  change while the transaction is processed (e.g., the request body parser,
  or a variable excluded from some rules), and the last match $"mv"$ with the
  list $"MV"$ of matches recorded by #fn[Apply]. None of them changes
  @alg:admit.
]

The basic component of a ModSecurity policy is called _rule_. A rule instructs
ModSecurity to extract an object from the current transaction and state,
transform it (e.g., to lowercase), match it against a syntactic pattern, and
apply a number of effects to update the current state afterwards.

#block(above: 1.2em, below: 1.2em)[
  *Definition 1* (Rule). A rule is a quadruple $r = (o, F, phi.alt, E)$, where:
  - $o$ is the object of the rule (from the current transaction and state).
  - $F$ is a sequence of transformations to be applied to the object.
  - $phi.alt$ is a pattern to be matched against the object after the
    transformation sequence.
  - $E$ is a sequence of effects to be applied to the current state after a
    successful match.
]

ModSecurity includes a number of objects, transformations, patterns and
effects. We abstract from these details and describe the semantics based on
four auxiliary functions:

- $Parse(o, t, s, i)$: extracts the object $o$ from the transaction $t$ and
  state $s$, parses it, and produces a sequence of values $V$ in return. The
  phase $i$ is included in the arguments because objects may be
  phase-dependent, e.g., a rule cannot extract the request body from $t$ in
  phase 1, because it is still unavailable to ModSecurity. #new[Each value
  comes with its name, e.g., the value of the request argument `a` is named
  `ARGS:a`; we write $(n, v) in V$ #chg[X1].]

- $Transform(v, F)$: creates a copy of the value $v$ after applying all the
  transformations $f in F$ one after the other, e.g., the value may be first
  Base64-decoded and then converted to lowercase. #new[The result is a
  sequence of values #chg[X4]: normally the single transformed value; for a
  rule with `multiMatch`, the value before the first transformation and after
  each transformation that changes it, each of which is matched.]

- $Match(v, phi.alt)$: matches the value $v$ against the pattern $phi.alt$,
  returning a boolean. In ModSecurity, $phi.alt$ can be expressed as a regular
  expression (as available in PCRE) or implement simple standard checks,
  e.g., numerical comparisons. #new[A pattern may contain _macros_ such as
  `%{tx.1}` or `%{REQUEST_HEADERS.Host}`, which stand for a value of the
  state or of the transaction. Before matching, they are replaced by their
  current values; we write #inst($phi.alt$) for the result #chg[X2]. A macro
  without a value stands for the empty string.]

- #new[$Apply(s, E, n, v)$ #chg[X3]]: creates a copy of the state $s$ after
  applying all the effects $e in E$ one after the other, e.g., an existing
  value may be increased and a new key set to 0 may be created. #new[The
  effects may refer to the name $n$ and the (transformed) value $v$ that
  matched, e.g., `setvar:tx.last=%{MATCHED_VAR}`. Two effects exist for
  this purpose: _record_, which sets $"mv"$ to $(n, v)$ and appends $(n, v)$
  to $"MV"$, and _capture_, which writes the groups of the rule's regular
  expression on $v$ into the keys `TX.0`–`TX.9`. The translation of Section 2 puts
  them first in $E$, for the rules of the configuration that need them.]

Rules by themselves do not yet define the ModSecurity semantics. In
particular, one or more rules are combined to form rule chains: all the rules
in the chain are applied in sequence and, if all of them trigger a successful
match, then ModSecurity takes a security action from the following set:

- $act("deny")$: the HTTP transaction is denied, i.e., either the request or
  the response is blocked, depending on the phase where the action is
  performed. No other rule chain needs to be checked.
- $act("allow")$: the HTTP transaction is allowed, i.e., the request will be
  forwarded to the server and the response will be delivered to the client. No
  other rule chain needs to be checked.
- $act("allowphase")$: the HTTP transaction is allowed in this phase. No other
  rule chain in the same phase needs to be checked.
- $act("pass")$: there is no evidence on whether the HTTP transaction should
  be allowed or denied. The security decision is deferred to the next rule
  chains.

To sum up, rule chains are defined as follows.

#block(above: 1.2em, below: 1.2em)[
  *Definition 2.* A rule chain is a pair $c = (R, a)$ where $R = r_1, ...,
  r_n$ with $n >= 1$ is a sequence of rules and $a in {act("pass"),
  act("deny"), act("allow"), act("allowphase")}$ is an action.
]

#figure(
  kind: "algorithm",
  caption: none,
  placement: auto,
  text(size: 10pt, pseudocode-list(booktabs: true, line-gap: 0.55em,
    numbered-title: [ModSecurity semantics (revised)])[
    + *function* #fn[Admit]$(t, p)$
      + $s <- {}$
      + *for* $i in {1, 2, 3, 4}$ *do*
        + _skip-phase_ $<-$ _false_
        + *for* $(R, a) in P[i]$ *do*
          + _proceed_ $<-$ _true_
          + *for* $j in {1, ..., |R|}$ *do*
            + *if* _proceed_ *then*
              + _matched_ $<-$ _false_
              + $(o, F, phi.alt, E) <- R[j]$
              + $V <- Parse(o, t, s, i)$
              + *for* $(n, v) in V$ *do* #chg[X1]
                + *for* $v' in Transform(v, F)$ *do* #chg[X4]
                  + *if* $not$ _skip-phase_ $and Match(v', #inst($phi.alt$))$ *then* #chg[X2] #line-label(<l-match>)
                    + _matched_ $<-$ _true_
                    + $s <- Apply(s, E, n, v')$ #chg[X3] #line-label(<l-apply>)
                    + *if* $j = |R|$ *then*
                      + *if* $a = act("deny")$ *then* *return* _false_
                      + *if* $a = act("allow")$ *then* *return* _true_
                      + *if* $a = act("allowphase")$ *then* _skip-phase_ $<-$ _true_
              + _proceed_ $<-$ _matched_
      + *return* _true_
  ]),
) <alg:admit>

Finally, we define ModSecurity policies, which just associate a
sequence of rule chains to each phase of policy enforcement.

#block(above: 1.2em, below: 1.2em)[
  *Definition 3.* A policy is a quadruple $p = (C_1, C_2, C_3, C_4)$,
  associating to each phase a sequence of rule chains.
]

The inner workings of ModSecurity are defined in @alg:admit. The algorithm
largely matches the previous informal explanation. We just note a few
delicate points. In particular, rules are checked sequentially and the action
of a rule chain is performed only if all the rules trigger a successful
match. Moreover, even though a match is found for a rule, additional matches
can be triggered for the same rule and they may trigger additional effects.
The last rule in the rule chain is special, because the first successful
match triggers the action associated with the chain and no other matches can
take place. Note that effects do not get undone when the application of a
rule chain fails because some rule did not trigger any successful match.

#new[
  @alg:admit is the algorithm of the original document; the arguments of
  three calls change, and the loop over values also goes over the values
  #fn[Transform] returns.
  - #chg[X1] Values have names, which #fn[Apply] needs.
  - #chg[X2] The pattern is instantiated before matching (@l-match). In the
    CRS at paranoia level 1, after the translation of Section 2, three rules
    need this: one compares two groups of the same `Range` header
    (`TX:2 "@lt %{tx.1}"`), one checks the `Content-Type` against a list
    of allowed types that the CRS itself extends for JSON requests, and
    one compares the host of the `Referer` with the `Host` header. Seven
    rules need it at level 4. All other macros in patterns name settings
    and are replaced by the translation.
  - #chg[X3] #fn[Apply] sees the match (@l-apply). The CRS needs this for
    captured groups that a later rule of the same chain reads (9 rules at
    level 1, 18 at level 4), for `MATCHED_VARS` and `MATCHED_VAR` read
    by the later rules of a chain (4 rules at level 1, 14 at level 4),
    and for variable names built from the matched name (1 rule at level 1,
    3 at level 4).
  - #chg[X4] `multiMatch` is used by 6 CRS rules at level 1 and 8 at level 4
    (path traversal, base64-encoded payloads, SQL injection), so that an
    attack is detected in a partly decoded form too.
]

= From ModSecurity configurations to policies <translation>

A ModSecurity configuration (SecLang) is mapped to a policy for one fixed
_configuration_: ModSecurity's own settings (`modsecurity.conf`: engine
mode, body access and limits) and the settings of the CRS (`crs-setup.conf`:
paranoia level, anomaly thresholds, allowed methods and content types, ...).
A different configuration gives a different policy. The mapping proceeds in
the following steps; each one says why the resulting policy behaves like the
configuration under @alg:admit.

+ *Rules and chains*. The action of a chain is
  the disruptive action of its first rule; `block` stands for the action of
  `SecDefaultAction` (in the CRS: $act("pass")$), and `drop`, `redirect` and
  `proxy` for $act("deny")$. `SecAction` is a rule whose object always has
  one value and whose pattern always matches. `t:none`, `SecDefaultAction`,
  `SecRuleUpdateTargetById` and `SecRuleRemoveById` are applied to the
  rules they concern. `SecMarker`s are kept until step 3. The effects $E$ of
  a rule are _record_, then _capture_ if the rule has the action `capture`,
  then its `setvar` and `ctl` actions in order.

+ *Static evaluation.* A `TX` key has a _known value_ at a point of the
  configuration if every rule that may write it before that point has a
  condition that does not depend on the transaction. In the CRS these are its
  settings, written by `SecAction`s and by the initialization rules of
  `REQUEST-901` from other settings. A rule chain that only reads keys with
  known values is evaluated now:
  - if it carries a `skipAfter` or `skip` and matches, the chains it would
    jump over are removed; a chain whose only purpose is the jump is removed
    too, whether it matches or not;
  - macros in patterns that name keys with known values are replaced by
    those values (not for `@rx`, whose expanded pattern ModSecurity
    escapes).
  This is where the paranoia level disappears: the CRS skips the rules of
  each level above the configured one with
  `SecRule TX:DETECTION_PARANOIA_LEVEL "@lt 2" ... skipAfter:END-...`,
  and all 184 such chains of CRS v4.30.0 (phases 1–4) are resolved. A
  chain that runs only conditionally (inside a skip that depends on
  the transaction, or removable by a `ctl` of step 4) makes its keys
  unknown unless both paths agree; its jump is resolved only if this
  cannot change which chains run.

+ *Skips that depend on the transaction.* A chain with `skipAfter:m` (or
  `skip:k`) that is still left gets the effect `setvar:tx.f=1`, for a fresh
  key `f`, on its last rule, so `f` is set exactly when the whole chain
  matched. Every chain it may jump over (up to the marker `m` in the same
  phase, or the next $k$ chains) receives a _guard_: a new first rule
  `SecRule &TX:/^(f|f'|...)$/ "@eq 0"` over the keys of all the skips that
  may jump over it. A chain whose guard fails is abandoned before its first
  rule, as it is in ModSecurity. CRS v4.30.0 has three such chains: 920280
  (no `Host` header), 950020 (compressed response) and 951100 (no SQL error
  message in the response).

+ *Rules removed at run time.* `ctl:ruleRemoveById`, `ruleRemoveByTag` and
  `ruleRemoveByMsg` are replaced by `setvar:tx.f=1` in the same place, and
  every later chain (in the same phase and in later phases) whose first rule
  has a matching identifier, tag or message gets the guard of `f`.
  ModSecurity checks removal before every rule, but rules inside a chain have
  no identifier, tag or message, so checking the first rule is enough. In
  the CRS: 920540 (removed by 920539 when `Content-Type` is form-urlencoded)
  and all rules tagged `OWASP_CRS` (removed by 905100 and 905110 for
  Apache's internal requests). `ctl:ruleEngine=Off` on the last rule of a
  chain is the same with every later chain guarded: no rule runs after it, in
  this phase or the next ones. CRS v3.3.9 uses it in 905100 and 905110
  instead of the removal by tag.

+ *`ctl` that changes what #fn[Parse] sees* (`ctl:requestBodyProcessor`,
  `forceRequestBodyVariable`, `ruleRemoveTargetByTag`, ...) are effects that
  write the corresponding entry of the state, which #fn[Parse] reads. Eight
  CRS rules (and two of `modsecurity.conf`) use them.

+ *Engine mode.* With `SecRuleEngine DetectionOnly` the action of every
  chain is $act("pass")$; with `Off` the policy has no chains. Switching to
  `DetectionOnly` or `On` at run time is not covered; neither CRS does it
  (CRS v3.3.9's sampling switches to `Off`, and is disabled by default).

+ *Bodies that ModSecurity cannot process* (larger than the limit with
  `Reject`, or not well formed for its parser) make it deny the transaction
  before the rules of phase 2 or 4. The policy starts phases 2 and 4 with a
  chain $((o_"body", (), "@unconditionalMatch", ()), act("deny"))$, whose
  object has a value exactly when the body of that phase cannot be processed.
  It stays $act("deny")$ in `DetectionOnly`: #fn[Parse] decides, as
  ModSecurity does, which of these rejections happen in that mode.

+ *`MATCHED_VARS`.* ModSecurity clears the list of matches when a chain
  starts. A chain that reads `MATCHED_VARS` is preceded by a chain of one
  rule that always matches and whose effect clears $"MV"$. (`MATCHED_VAR`
  needs nothing: in the CRS, the rule before the reader, in the same chain,
  always sets it.)

+ *Pruning.* `capture` on a rule in the case when no rule of the same chain
  reads the matched groups later, and `setvar` on keys that no rule reads,
  are dropped. This step is optional, and it shows how much of the state
  the CRS really uses: at paranoia level 1, 165 of 174 captures and 157
  `setvar`s are left out (Appendix A).

After these steps the policy contains no markers, skips or `ctl` that
changes control flow. What remains is a quadruple $(C_1, C_2, C_3, C_4)$ in
the sense of Definition 3.

= What is left out <left-out>

These features of ModSecurity are not in the model. Each is either unused by
the CRS in the configurations above or was found not to change the decision
or the matched rules on any tested transaction (Section 4); a difference
found later is decided case by case.

- *Exceeding the PCRE limits* is a non-match in #fn[Match], as in
  ModSecurity, but the flag `TX:MSC_PCRE_LIMITS_EXCEEDED` that ModSecurity
  also sets is not modeled. Only rule 200005 of `modsecurity.conf` reads it,
  in phase 2, before the CRS's own phase-2 rules, which are where the limits
  are usually exceeded. The one transaction where this matters is tolerated
  (Section 4).
- *Captures outside a match.* ModSecurity writes the groups when the regular
  expression matches, even if the operator is negated and the rule fails;
  this revision writes them only on a successful match. No CRS rule reads the
  groups of a negated operator.
- *Rule errors* (an operator that fails): no CRS rule failed in this
  way on any tested transaction.
- *`allow:request`, `ctl:ruleEngine` other than `Off`,* persistent
  collections (`IP`, `GLOBAL`, `initcol`) and the logging phase: not used by
  CRS v4.30.0 in phases 1–4 (`initcol` is, but nothing reads the
  collections). CRS v3.3.9 writes `IP` after detecting a scanner, for later
  transactions (Appendix A).

= Validation <validation>

A reference implementation of @alg:admit and of the translation of
@translation (`ref/specialize.py`) was run on the transactions
below and compared with the traces that ModSecurity
v2.9.15 recorded for them. The reference computes #fn[Parse],
#fn[Transform] and #fn[Match] itself, from ports of ModSecurity's code. A
transaction agrees when the decision (allowed or denied, phase, deciding
chain) and the sequence of rule matches are the same; the rules that the
translation removes are left out of ModSecurity's sequence.

#table(
  columns: (1fr, auto, auto, auto, auto),
  stroke: none,
  inset: (x: 5pt, y: 3pt),
  table.hline(),
  table.header([*Corpus, configuration*], [*Agree*], [*Differ*], [*Not compared*], [*Total*]),
  table.hline(stroke: 0.5pt),
  [CRS v4.30.0 tests, test profile (detection, PL4)], n(5167), n(0), n(13), n(5180),
  [CRS v4.30.0 tests, blocking, PL1], n(5180), n(0), n(0), n(5180),
  [#h(1em) PL2, PL3, PL4 (each)], n(5166), n(1), n(13), n(5180),
  [CSIC 2010 sample, CRS v4.30.0 blocking, PL1], n(4054), n(0), n(0), n(4054),
  [#h(1em) PL2, PL3, PL4 (each)], n(4045), n(0), n(9), n(4054),
  [CRS v3.3.9 tests, detection, PL4#super[a]], n(2418), n(0), n(0), n(2418),
  [CSIC 2010 sample, CRS v3.3.9 blocking, PL1], n(4054), n(0), n(0), n(4054),
  table.hline(stroke: 0.5pt),
  [Test policies and ModSecurity regression tests#super[b]], n(359), n(3), n(38), n(400),
  table.hline(),
)
#text(size: 0.9em)[
  #super[a] Without the 11 tests that write the persistent `IP` collection
  and the 725 that read what they wrote in an earlier transaction.
  #super[b] Policies written to exercise single constructs of ModSecurity
  (`rulesets/stage-a`) and ModSecurity's own tests, mostly outside the CRS;
  38 use constructs revision 4 leaves out (`allow:request`, `ctl:ruleEngine`
  other than `Off`, ...) or that the reference does not model.
]

The transactions not compared are those where ModSecurity reads
uninitialized memory (a `MATCHED_VARS` value with a NUL byte).

*Differences.* All of them are features that Section 3 leaves out:
- CRS test 932239-7 at levels 2–4: rule 932239 exceeds the PCRE limits in
  phase 1, and rule 200005 of `modsecurity.conf` denies at the start of
  phase 2 because of the flag `TX:MSC_PCRE_LIMITS_EXCEEDED`. Revision 4 also
  denies in phase 2, but through the CRS's anomaly score (rule 949110). The
  CRS test image raises the limits from 1000 to 100,000, and the test profile
  does not differ. *Tolerated:* the decision and its phase are the same, and
  modeling the flag would make #fn[Match] write the state.
- Test policy 15 and the regression test `misc_10-pcre-1`: the same flag.
- Test policy 33: a negated, capturing `@rx` whose groups a later rule
  reads; no CRS rule does this.

*Every extension is needed.* On the CRS test profile, where every rule runs,
removing one extension at a time gives:

#table(
  columns: (1fr, auto, auto),
  stroke: none,
  inset: (x: 5pt, y: 3pt),
  table.hline(),
  table.header([*Revision 4 without*], [*Agree*], [*Differ*]),
  table.hline(stroke: 0.5pt),
  [nothing], n(5167), n(0),
  [#chg[X2] macros in patterns], n(2202), n(2965),
  [#chg[X3] the match in #fn[Apply] (record, names)], n(4166), n(1014),
  [#chg[X3] captures], n(2126), n(3041),
  [#chg[X4] `multiMatch`], n(5058), n(109),
  [pruning (step 9 of @translation)], n(5167), n(0),
  table.hline(),
)

#pagebreak()
#set heading(numbering: "A.1.")
#counter(heading).update(0)

= How much of ModSecurity the CRS needs <usage>

The table shows, for each configuration, what the translation of
@translation does and how many rules still need each extension of
@alg:admit (`tools/rev4_sites.py`). The configurations are those of
Section 4: CRS v4.30.0 blocking at paranoia levels 1 to 4 (its test profile,
detection mode at level 4, gives the same counts as level 4), and CRS v3.3.9
blocking at level 1 and in detection mode at level 4. All have
`modsecurity.conf-recommended` in front.

#table(
  columns: (1fr, auto, auto, auto, auto, auto, auto),
  stroke: none,
  inset: (x: 5pt, y: 3pt),
  table.hline(),
  table.header([], [*v4 PL1*], [*PL2*], [*PL3*], [*PL4*], [*v3.3 PL1*], [*PL4*]),
  table.hline(stroke: 0.5pt),
  [Rule chains, phases 1–4], n(622), n(622), n(622), n(622), n(628), n(628),
  [Chains with `skip`/`skipAfter`], n(190), n(190), n(190), n(190), n(212), n(212),
  [#h(1em) left after static evaluation], n(3), n(3), n(3), n(3), n(2), n(2),
  [Rules removed by static evaluation], n(351), n(236), n(199), n(189), n(511), n(421),
  [`capture` (after static evaluation)], n(174), n(251), n(275), n(279), n(139), n(195),
  [#h(1em) whose groups are read (kept)], n(9), n(18), n(18), n(18), n(8), n(9),
  [`setvar` on keys nobody reads (dropped)], n(157), n(239), n(264), n(269), n(113), n(169),
  table.hline(stroke: 0.5pt),
  [#chg[X2] Macros left in patterns], n(3), n(7), n(7), n(7), n(3), n(4),
  [#chg[X3] Targets `MATCHED_VAR(S)`], n(4), n(14), n(14), n(14), n(2), n(6),
  [#chg[X3] Effects naming the match], n(1), n(2), n(3), n(3), n(0), n(2),
  [#chg[X4] `multiMatch`], n(6), n(8), n(8), n(8), n(3), n(4),
  table.hline(stroke: 0.5pt),
  [Chains with a guard (steps 3, 4)], n(262), n(352), n(385), n(394), n(183), n(260),
  [#h(1em) flags behind the guards], n(6), n(6), n(6), n(6), n(4), n(4),
  [`ctl` that changes #fn[Parse] (step 5)], n(8), n(8), n(8), n(8), n(5), n(5),
  table.hline(),
)

*Can the paranoia level be baked in?* Yes. All 184 paranoia-level skips of
CRS v4.30.0 in phases 1–4, and 3 more that test other settings (sampling, and
`crs_skip_response_analysis` twice), are decided by static evaluation. Only 3
skips depend on the request (920280, 950020, 951100), and they become guards,
so Algorithm 1 needs no flow control at all. The same holds for CRS v3.3.9
(210 of 212; the two left are 910120, which reads the persistent `IP`
collection, and 920280). Most guards come from a single flag: 905100 and 905110 remove
every rule tagged `OWASP_CRS` for Apache's internal requests, so every CRS
chain after them is guarded by it.

*Which uses of the state can be omitted?*
- *Captures:* 165 of the 174 captures left at level 1 (261 of 279 at level 4)
  are only shown in log messages. The others feed a later rule of the same
  chain; no rule reads groups captured by another chain. Captures are
  therefore modeled as an effect of #fn[Apply], not as a side effect of
  #fn[Match].
- *Macros:* of the 30 macros in patterns of CRS v4.30.0, all but 3 at level
  1 (7 at level 4) name settings and are replaced by the translation; those
  left compare with a captured group, with a request header or argument, or
  with a list the CRS extends per request (#chg[X2]). Macros in `setvar` values mostly
  name the anomaly score weights, which #fn[Apply] can read from the state as
  in the original document. Only 1 to 3 rules build a variable name or value
  from the match (#chg[X3]). Macros in `msg` and `logdata` play no role.
- *`MATCHED_VAR`, `MATCHED_VARS`:* only read by later rules of the same chain
  (4 rules at level 1, 14 at level 4). They need the record effect and, for
  `MATCHED_VARS`, a reset before the chain (step 8).
- *Persistent collections:* CRS v4.30.0 only opens them (`initcol`, rule
  901320) and never reads them; they are left out. CRS v3.3.9's DoS
  protection is disabled by default and removed by static evaluation, but its
  IP reputation rules (910) read `IP`, and 913100–913120 write it when they
  detect a scanner, for later transactions. Revision 4 reads `IP` as empty
  and does not cover the writes: these are the 11 tests excluded in
  Section 4.
- *Unread `setvar`s:* 157 at level 1 (269 at level 4), mostly per-category
  scores and `*_matched_var_name` keys that only log messages show.

Dropping the pruned captures and setvars changes nothing on any tested
transaction (Section 4, ablation "without pruning").
