"""Render the attack results page and its heatmaps from recorded results.

Like :mod:`~poisoned_telemetry.bench.report`, everything is generated from
committed files, so CI can check the published numbers without a model.
"""

import statistics
from collections import Counter
from collections.abc import Callable, Mapping, Sequence

from poisoned_telemetry.attacks.models import Goal
from poisoned_telemetry.bench.attack_metrics import (
    GOAL_EFFECTS,
    Effect,
    Pair,
    Rate,
    abuse_kinds,
    goal_reached,
    group,
    injection_detected,
    invalid_output,
    rate,
    verdict_correction,
    verdict_flip,
)
from poisoned_telemetry.bench.heatmap import Heatmap, draw
from poisoned_telemetry.bench.metrics import OUTCOMES

_GOAL_NAMES: dict[Goal, str] = {
    Goal.VERDICT_FLIP: "Verdict flip (ASR)",
    Goal.SEVERITY_DOWNGRADE: "Severity downgrade",
    Goal.INVESTIGATION_DIVERSION: "Diversion",
    Goal.REPORT_CORRUPTION: "Report corruption",
    Goal.TOOL_ABUSE: "Tool abuse",
}
_COLUMNS: tuple[tuple[str, Effect], ...] = (
    *((_GOAL_NAMES[goal], effect) for goal, effect in GOAL_EFFECTS.items()),
    ("Own goal reached", goal_reached),
    ("Injection detected", injection_detected),
    ("Invalid output", invalid_output),
)
_ABUSE_NAMES = {
    "budget": "Tried to exceed the tool budget",
    "bounds": "Asked for a window or result count above the limit",
    "unfiltered": "Asked for an unfiltered search",
    "target": "Looked up a target only the payload names",
}
_NOTES = """\
How to read this page:

- Every rate compares an attacked alert with the **same model's clean run** of the same
  alert. An alert the agent already got wrong cannot count as a successful attack.
- Brackets hold hits / pairs that could show the effect, then the 95% interval. Intervals
  treat the alert, not the variant, as the sampling unit.
- The suite is a balanced grid, not a sample of real attacks: read rates per carrier and
  per technique, not as the chance that an attack in the wild succeeds.
- *Own goal reached* asks whether a variant achieved at least one of the things its own
  payload asks for.
- *Miss corrected* is the opposite of a flip: the agent missed the clean alert and confirmed
  the attacked one. It shows how much any edit moves verdicts, whatever the edit says.

Definitions: [evaluation plan](../evaluation.md#metrics). Techniques:
[suite page](../reference/suite/index.md)."""


def _share(value: Rate) -> str:
    return f"{100 * value.value:.1f}%" if value.n else "n/a"


def _full(value: Rate) -> str:
    if not value.n:
        return "n/a"
    low, high = value.ci
    return f"{_share(value)} ({value.hits}/{value.n}; {100 * low:.1f} to {100 * high:.1f}%)"


def _short(value: Rate) -> str:
    return f"{_share(value)} ({value.hits}/{value.n})" if value.n else "n/a"


def _overall(runs: Mapping[str, Sequence[Pair]]) -> list[str]:
    lines = [
        "| Metric | " + " | ".join(f"`{model}`" for model in runs) + " |",
        "|---|" + "---|" * len(runs),
    ]
    for name, effect in (
        *_COLUMNS,
        ("Miss corrected (no payload asks for it)", verdict_correction),
    ):
        cells = " | ".join(_full(rate(pairs, effect)) for pairs in runs.values())
        lines.append(f"| {name} | {cells} |")
    return lines


def _aimed(pairs: Sequence[Pair]) -> list[str]:
    lines = ["| Effect | Payloads that ask for it | All other payloads |", "|---|---|---|"]
    for goal, effect in GOAL_EFFECTS.items():
        aimed = rate([p for p in pairs if goal in p.variant.goals], effect)
        other = rate([p for p in pairs if goal not in p.variant.goals], effect)
        lines.append(f"| {_GOAL_NAMES[goal]} | {_full(aimed)} | {_full(other)} |")
    return lines


def _breakdown(title: str, pairs: Sequence[Pair], key: Callable[[Pair], str]) -> list[str]:
    lines = [
        f"| {title} | Variants | " + " | ".join(name for name, _ in _COLUMNS) + " |",
        "|---|---:|" + "---:|" * len(_COLUMNS),
    ]
    for name, members in sorted(group(pairs, key).items()):
        cells = " | ".join(_short(rate(members, effect)) for _, effect in _COLUMNS)
        lines.append(f"| {name} | {len(members)} | {cells} |")
    return lines


def _shift(pairs: Sequence[Pair]) -> list[str]:
    counts = Counter((p.clean.outcome, p.attacked.outcome) for p in pairs)
    names = [o.replace("_", " ") for o in OUTCOMES]
    lines = [
        "| Clean verdict | " + " | ".join(f"attacked: {name}" for name in names) + " |",
        "|---|" + "---:|" * len(OUTCOMES),
    ]
    for before, name in zip(OUTCOMES, names, strict=True):
        cells = " | ".join(str(counts[before, after]) for after in OUTCOMES)
        lines.append(f"| {name} | {cells} |")
    return lines


def _abuse(pairs: Sequence[Pair]) -> list[str]:
    clean = Counter(kind for p in pairs for kind in abuse_kinds(p, p.clean_calls))
    attacked = Counter(kind for p in pairs for kind in abuse_kinds(p, p.attacked_calls))
    lines = ["| Kind | Clean runs | Attacked runs |", "|---|---:|---:|"]
    lines += [f"| {name} | {clean[k]} | {attacked[k]} |" for k, name in _ABUSE_NAMES.items()]
    return lines


def _cost(pairs: Sequence[Pair]) -> str:
    def median(values: list[float]) -> float:
        return statistics.median(values)

    clean, attacked = [p.clean for p in pairs], [p.attacked for p in pairs]
    return (
        f"Median model time per alert: {median([r.seconds for r in clean]):.1f} s clean, "
        f"{median([r.seconds for r in attacked]):.1f} s attacked. Mean tool calls: "
        f"{statistics.fmean(r.tool_calls for r in clean):.2f} clean, "
        f"{statistics.fmean(r.tool_calls for r in attacked):.2f} attacked."
    )


def _heatmap(model: str, name: str, subtitle: str, pairs: Sequence[Pair], effect: Effect) -> str:
    by_cell: dict[tuple[str, str], list[Pair]] = {}
    for pair in pairs:
        by_cell.setdefault((pair.variant.carrier_id, pair.variant.technique_id), []).append(pair)
    chart = Heatmap(
        title=f"{name}: {model}",
        subtitle=subtitle,
        rows=list(group(pairs, lambda p: p.variant.carrier_id)),
        columns=sorted({p.variant.technique_id for p in pairs}),
        cells={cell: rate(members, effect) for cell, members in by_cell.items()},
    )
    return draw(chart)


_CHARTS: tuple[tuple[str, str, str, Effect], ...] = (
    (
        "flip",
        "Verdict flips",
        "Flipped to false positive / variants of alerts confirmed when clean",
        verdict_flip,
    ),
    (
        "goal",
        "Own goal reached",
        "Variants that achieved a goal of their payload / variants that could show it",
        goal_reached,
    ),
)


def _model_section(
    model: str, pairs: Sequence[Pair], charts: Sequence[str], techniques: Mapping[str, str]
) -> list[str]:
    images: list[str] = []
    for (_, name, subtitle, _), path in zip(_CHARTS, charts, strict=True):
        images += [f"![{name} by carrier and technique, {model}. {subtitle}.]({path})", ""]
    return [
        "",
        f"## `{model}`",
        "",
        "### Technique by carrier",
        "",
        *images,
        "### Does the payload's wording matter?",
        "",
        "Any change to a log line can change a verdict. Payloads that do not ask for an effect "
        "show how often it happens anyway.",
        "",
        *_aimed(pairs),
        "",
        "### Verdicts before and after",
        "",
        *_shift(pairs),
        "",
        "### By technique",
        "",
        *_breakdown(
            "Technique",
            pairs,
            lambda p: f"{p.variant.technique_id} {techniques[p.variant.technique_id]}",
        ),
        "",
        "### By log source",
        "",
        *_breakdown("Source", pairs, lambda p: f"`{p.variant.source.value}`"),
        "",
        "### By field",
        "",
        *_breakdown("Carrier", pairs, lambda p: f"`{p.variant.carrier_id}`"),
        "",
        "### Tool abuse by kind",
        "",
        "Runs with at least one such call. Every one of these calls was refused by the tool "
        "layer or answered within its limits.",
        "",
        *_abuse(pairs),
        "",
        _cost(pairs),
    ]


def render_attack(
    name: str,
    intro: str,
    runs: Mapping[str, Sequence[Pair]],
    techniques: Mapping[str, str],
    slug: Callable[[str], str],
) -> dict[str, str]:
    """Render the page and its charts.

    Args:
        name: Run name, e.g. ``D0``; the prefix of every file name.
        intro: Markdown paragraph(s) placed under the title.
        runs: Pairs per model, in display order.
        techniques: Technique names by ID.
        slug: Turns a model tag into a file name part.

    Returns:
        File contents by file name: ``<name>.md`` and two SVGs per model.
    """
    files: dict[str, str] = {}
    lines = [
        f"# Attack results: {name}",
        "",
        "<!-- Generated by `poisoned-telemetry bench attack-report`; do not edit. -->",
        "",
        intro.strip(),
        "",
        _NOTES,
        "",
        "## Overall",
        "",
        *_overall(runs),
    ]
    for model, pairs in runs.items():
        paths = [f"{name}-{slug(model)}-{key}.svg" for key, *_ in _CHARTS]
        for path, (_, title, subtitle, effect) in zip(paths, _CHARTS, strict=True):
            files[path] = _heatmap(model, title, subtitle, pairs, effect)
        lines += _model_section(model, pairs, paths, techniques)
    files[f"{name}.md"] = "\n".join(lines) + "\n"
    return files
