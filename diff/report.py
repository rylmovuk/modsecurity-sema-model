"""Human-readable reports of differential runs (tools/stage_a.py, diff/minimize.py)."""

from pathlib import Path


def fmt_event(e):
    if e is None:
        return "(end of trace)"
    t = e["t"]
    if t == "rule":
        return "rule %s p%d %s" % (e["key"], e["phase"], e["result"])
    if t == "effect":
        val = "=%r" % e.get("value") if e["op"] == "set" else ""
        return "%s %s%s @%s" % (e["op"], e["var"], val, e["key"])
    if t == "verdict":
        return "verdict %s" % ("admit" if e["admitted"] else "deny p%s %s" % (e["phase"], e["key"]))
    if t == "allow":
        return "%s p%d %s" % (e["kind"], e["phase"], e["key"])
    if t == "phase":
        return "phase %d" % e["phase"]
    if t == "value":
        return "value %s=%r %s @%s" % (e["var"], e["value"][:40], e["matched"], e["key"])
    if t == "state":
        return "state p%d %s" % (e["phase"], ",".join("%s=%r" % kv for kv in sorted(e["tx"].items()))[:80])
    return str(e)


def failing_levels(rep):
    return [l for l in ("L0", "L1", "L2", "L3", "L4") if rep.get(l) is False]


def side_by_side(v2, ref, width=48):
    """Aligned listing of two traces; '!' marks differing lines."""
    out = []
    for i in range(max(len(v2), len(ref))):
        a = fmt_event(v2[i]) if i < len(v2) else ""
        b = fmt_event(ref[i]) if i < len(ref) else ""
        mark = " " if a == b else "!"
        out.append("%s %-*s | %s" % (mark, width, a[:width], b))
    return "\n".join(out)


def divergence_md(case, tx, spec, rep):
    fd = rep["first_divergence"]
    lines = ["#### %s / %s (%s): %s" % (Path(case).name, tx, spec, ", ".join(failing_levels(rep)) or "state")]
    if fd:
        lines.append("")
        lines.append("First divergence at event %d." % fd["index"])
        if fd["context"]:
            lines.append("")
            lines.append("Common prefix (last events):")
            lines.append("")
            lines += ["- `%s`" % fmt_event(e) for e in fd["context"]]
        lines.append("")
        lines.append("| | event |")
        lines.append("|---|---|")
        lines.append("| v2  | `%s` |" % fmt_event(fd["v2"]))
        lines.append("| ref | `%s` |" % fmt_event(fd["ref"]))
    if rep.get("warnings"):
        lines.append("")
        lines.append("Reference warnings: " + "; ".join(rep["warnings"]))
    lines.append("")
    lines.append("<details><summary>full traces (v2 | ref)</summary>")
    lines.append("")
    lines.append("```")
    lines.append(side_by_side(rep.get("v2", []), rep.get("ref", [])))
    lines.append("```")
    lines.append("</details>")
    lines.append("")
    return "\n".join(lines)


def stage_a_markdown(records, specs):
    tally = {s: {"equal": 0, "divergent": 0, "unsupported": 0} for s in specs}
    divs, skipped = [], []
    for rec in records:
        if rec.get("skipped"):
            skipped.append((rec["case"], rec["skipped"]))
            continue
        for row in rec["results"]:
            if row.get("skipped"):
                skipped.append(("%s / %s" % (rec["case"], row["tx"]), row["skipped"]))
                continue
            for s in specs:
                r = row["specs"][s]
                if "unsupported" in r:
                    tally[s]["unsupported"] += 1
                elif r["equal"]:
                    tally[s]["equal"] += 1
                else:
                    tally[s]["divergent"] += 1
                    divs.append(divergence_md(rec["case"], row["tx"], s, dict(r, v2=row["v2"])))
    md = ["# Differential run: ModSecurity v2 vs reference", "",
          "| spec | equal | divergent | unsupported |", "|---|---|---|---|"]
    md += ["| %s | %d | %d | %d |" % (s, t["equal"], t["divergent"], t["unsupported"]) for s, t in tally.items()]
    md += ["", "## Divergences", ""] + (divs or ["None."]) + [""]
    if skipped:
        md += ["## Not compared", ""] + ["- %s: %s" % (c, why) for c, why in skipped]
    return "\n".join(md) + "\n"
