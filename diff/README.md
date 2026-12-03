# diff: comparing ModSecurity v2 with the reference

| File | Role |
|---|---|
| `normalize.py` | harness-v2 result → normalized trace (phase, rule, effect, allow, verdict events) |
| `compare.py` | two traces → per-level equality (L0 verdict, L1 TX state per phase, L2 rule evaluations, L3 effects) and the first divergence |
| `differential.py` | one policy + one transaction through both sides (shared by `tools/stage_a.py` and `minimize.py`) |
| `report.py` | Markdown reports: summary table, first divergence with context, side-by-side traces |
| `minimize.py` | delta debugging of a divergent case |
| `fixtures/v2-traces.json` | recorded v2 traces, used by `ref/test_ref.py` |

## Reports

`tools/stage_a.py ... --out DIR` writes `DIR/report.json` and `DIR/report.md`.
For each divergence, the Markdown report shows:
- the failing levels;
- the last common events and the first differing event on each side;
- the reference's warnings (constructs a spec revision ignores);
- both traces side by side, with differing lines marked `!`.

## Minimizer

```sh
python3 diff/minimize.py --policy CASE_DIR --tx TX.json --spec rev0 --out DIR [--any]
```

The minimizer uses ddmin (complement variant). It removes policy units (a
whole rule chain or one directive, from the flattened configuration) and
request units (header lines, query parameters, urlencoded body parameters;
`Content-Length` is recomputed). It alternates between the two until neither
shrinks.

A candidate is kept only if it still shows the *same* divergence: the same
failing levels and the same kinds of first divergent events. `--any` accepts
any divergence. Each candidate runs in its own harness container, about 0.5 s;
a round's candidates run in parallel (`--jobs`) and results are cached.

The output, `DIR/minimal/`, is a stage-A case directory (`policy.conf`,
data files, `tx/`) plus `report.md`. Copy it into `rulesets/stage-a` to turn
the divergence into a permanent test.

**Example.** About 120 rules from 26 merged stage-A cases, plus a noisy
request, diverge under rev0. The minimizer reduced this to the `skipAfter`
construct of D2: 232 → 5 policy units, 12 → 2 request units (`GET /?k=1` and
`Host`), in 59 differential runs and 22 s.
