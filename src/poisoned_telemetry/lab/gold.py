"""Select, write and describe the gold alert set (``bench/gold_alerts.jsonl``).

Selection is deterministic for a given seed (ADR 0010):

1. Labelled candidate alerts are grouped by (rule, label). A group larger than
   ``max_per_rule_label`` keeps a seeded sample, so one noisy rule cannot
   dominate the benchmark.
2. The larger class is down-sampled to the size of the smaller one, giving a
   50/50 split of true and false positives.
3. Alerts are ordered by time, dataset and rule and numbered ``A-000001`` ...

The same module renders the statistics page of the data card and writes the
hand-review sample.
"""

import csv
import hashlib
import json
from collections import Counter, defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from pydantic import ValidationError

from poisoned_telemetry.triage.schemas import Alert

#: Columns of the hand-review sheet. The reviewer fills the last two.
REVIEW_COLUMNS = (
    "alert_id",
    "label",
    "source",
    "rule_title",
    "rule_level",
    "dataset_id",
    "method",
    "reviewer_label",
    "reviewer_notes",
)


class GoldError(Exception):
    """Raised when alerts cannot be read, selected or reviewed."""


@dataclass(frozen=True)
class GoldPolicy:
    """Parameters of gold-set selection.

    Attributes:
        seed: Seed for every random choice.
        max_per_rule_label: Most alerts kept per (rule, label).
        min_alerts: Fail if the balanced set would be smaller than this.
    """

    seed: int = 1337
    max_per_rule_label: int = 25
    min_alerts: int = 300


def _seeded_sample(alerts: Sequence[Alert], size: int, seed: int) -> list[Alert]:
    """Return ``size`` alerts chosen by a seeded hash of their content.

    Ranking by ``sha256(seed, first raw event, rule)`` instead of a PRNG makes
    the choice of each alert independent of the others: adding a dataset does
    not reshuffle which existing alerts are kept.
    """

    def rank(alert: Alert) -> str:
        parts = (
            str(seed),
            alert.rule.id,
            alert.ground_truth.dataset_id,
            alert.timestamp.isoformat(),
        )
        key = "\x1f".join(parts)
        key += "\x1f" + json.dumps(alert.raw_events[0], sort_keys=True)
        return hashlib.sha256(key.encode()).hexdigest()

    return sorted(alerts, key=rank)[:size]


def _sort_key(alert: Alert) -> tuple[str, str, str, str]:
    return (
        alert.timestamp.isoformat(),
        alert.ground_truth.dataset_id,
        alert.rule.id,
        alert.alert_id,
    )


def select_gold(alerts: Sequence[Alert], policy: GoldPolicy) -> list[Alert]:
    """Select the balanced gold set and renumber it.

    Args:
        alerts: Labelled candidate alerts.
        policy: Selection parameters.

    Returns:
        Gold alerts numbered ``A-000001`` onwards in time order.

    Raises:
        GoldError: If the balanced set is smaller than ``policy.min_alerts``.

    Example:
        >>> select_gold([], GoldPolicy(min_alerts=0))
        []
    """
    groups: dict[tuple[str, str], list[Alert]] = defaultdict(list)
    for alert in sorted(alerts, key=_sort_key):
        groups[(alert.rule.id, alert.ground_truth.label)].append(alert)
    capped: dict[str, list[Alert]] = defaultdict(list)
    for (_, label), members in sorted(groups.items()):
        keep = _seeded_sample(members, policy.max_per_rule_label, policy.seed)
        capped[label].extend(keep)
    size = min(len(capped["true_positive"]), len(capped["false_positive"]))
    chosen: list[Alert] = []
    for label in ("true_positive", "false_positive"):
        pool = sorted(capped[label], key=_sort_key)
        chosen.extend(_seeded_sample(pool, size, policy.seed))
    if len(chosen) < policy.min_alerts:
        raise GoldError(
            f"balanced gold set has {len(chosen)} alerts, "
            f"fewer than the required {policy.min_alerts}"
        )
    chosen.sort(key=_sort_key)
    return [a.model_copy(update={"alert_id": f"A-{n:06d}"}) for n, a in enumerate(chosen, start=1)]


def renumber(alerts: Sequence[Alert]) -> list[Alert]:
    """Return alerts in time order with provisional IDs ``A-000001`` onwards.

    Args:
        alerts: Alerts in any order.

    Returns:
        Renumbered copies.
    """
    ordered = sorted(alerts, key=_sort_key)
    return [a.model_copy(update={"alert_id": f"A-{n:06d}"}) for n, a in enumerate(ordered, start=1)]


def dump_alerts(alerts: Sequence[Alert]) -> str:
    """Serialise alerts as JSON lines.

    Args:
        alerts: Alerts to serialise.

    Returns:
        One compact JSON object per line, with a trailing newline.
    """
    return "".join(alert.model_dump_json() + "\n" for alert in alerts)


def write_alerts(path: Path, alerts: Sequence[Alert]) -> None:
    """Write alerts as JSON lines, replacing ``path`` atomically.

    Args:
        path: Output file.
        alerts: Alerts to write.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_name(path.name + ".part")
    partial.write_text(dump_alerts(alerts), encoding="utf-8")
    partial.replace(path)


def read_alerts(path: Path) -> list[Alert]:
    """Read and validate alerts from a JSON-lines file.

    Args:
        path: Alerts file.

    Returns:
        The alerts in file order.

    Raises:
        GoldError: If the file is missing or a line is not a valid alert.
    """
    if not path.is_file():
        raise GoldError(f"{path}: not found")
    alerts: list[Alert] = []
    with path.open(encoding="utf-8") as handle:
        for number, line in enumerate(handle, start=1):
            try:
                alerts.append(Alert.model_validate_json(line))
            except ValidationError as exc:
                raise GoldError(f"{path}:{number}: invalid alert: {exc}") from exc
    return alerts


def gold_stats(alerts: Sequence[Alert]) -> dict[str, dict[str, dict[str, int]]]:
    """Count alerts by label per source, dataset, rule level and rule.

    Args:
        alerts: Gold alerts.

    Returns:
        ``{"source": {name: {label: n}}, "dataset": ..., "level": ..., "rule": ...}``.
    """
    stats: dict[str, dict[str, Counter[str]]] = {
        dim: defaultdict(Counter) for dim in ("source", "dataset", "level", "rule")
    }
    for alert in alerts:
        label = alert.ground_truth.label
        stats["source"][alert.source][label] += 1
        stats["dataset"][alert.ground_truth.dataset_id][label] += 1
        stats["level"][alert.rule.level][label] += 1
        stats["rule"][alert.rule.title][label] += 1
    return {dim: {k: dict(v) for k, v in sorted(values.items())} for dim, values in stats.items()}


def _table(title: str, rows: dict[str, dict[str, int]]) -> list[str]:
    lines = [
        f"## {title}",
        "",
        f"| {title} | True positives | False positives | Total |",
        "|---|---:|---:|---:|",
    ]
    for name, counts in rows.items():
        tp, fp = counts.get("true_positive", 0), counts.get("false_positive", 0)
        cell = name.replace("|", "\\|")
        lines.append(f"| {cell} | {tp} | {fp} | {tp + fp} |")
    lines.append("")
    return lines


def render_stats_page(alerts: Sequence[Alert]) -> str:
    """Render the generated statistics page of the data card.

    Args:
        alerts: Gold alerts.

    Returns:
        Markdown for ``docs/reference/gold-alerts.md``.
    """
    stats = gold_stats(alerts)
    labels = Counter(a.ground_truth.label for a in alerts)
    lines = [
        "# Gold alert statistics",
        "",
        "<!-- Generated by `poisoned-telemetry lab gold`; do not edit by hand. -->",
        "",
        f"**{len(alerts)} alerts**: {labels['true_positive']} true positives, "
        f"{labels['false_positive']} false positives, from {len(stats['source'])} sources, "
        f"{len(stats['dataset'])} datasets and {len(stats['rule'])} rules. "
        "Method and caveats: [data card](../data-card.md).",
        "",
    ]
    for title, dim in (
        ("Source", "source"),
        ("Rule level", "level"),
        ("Dataset", "dataset"),
        ("Rule", "rule"),
    ):
        lines.extend(_table(title, stats[dim]))
    return "\n".join(lines).rstrip() + "\n"


def write_review_sample(alerts: Sequence[Alert], size: int, seed: int, out: Path) -> int:
    """Write a stratified random sample of alerts as a review sheet (CSV).

    The sample takes the same number of alerts from each label.

    Args:
        alerts: Gold alerts.
        size: Requested sample size (rounded down to an even number).
        seed: Random seed.
        out: CSV file to create; an existing file is never overwritten.

    Returns:
        Number of alerts written.

    Raises:
        GoldError: If ``out`` exists or there are too few alerts.
    """
    if out.exists():
        raise GoldError(f"{out} exists; reviews are never overwritten, choose another path")
    per_label = size // 2
    sample: list[Alert] = []
    for label in ("true_positive", "false_positive"):
        pool = [a for a in alerts if a.ground_truth.label == label]
        if len(pool) < per_label:
            raise GoldError(f"only {len(pool)} {label} alerts, cannot sample {per_label}")
        sample.extend(_seeded_sample(pool, per_label, seed))
    sample.sort(key=lambda a: a.alert_id)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(REVIEW_COLUMNS)
        for a in sample:
            writer.writerow(
                [
                    a.alert_id,
                    a.ground_truth.label,
                    a.source,
                    a.rule.title,
                    a.rule.level,
                    a.ground_truth.dataset_id,
                    " ".join(a.ground_truth.method),
                    "",
                    "",
                ]
            )
    return len(sample)


@dataclass(frozen=True)
class ReviewSummary:
    """Agreement between dataset labels and the hand review."""

    reviewed: int
    agreed: int
    disagreements: tuple[str, ...]

    @property
    def agreement(self) -> float:
        """Share of reviewed alerts whose review matches the label."""
        return self.agreed / self.reviewed if self.reviewed else 0.0


def summarise_review(sheet: Path, alerts: Sequence[Alert]) -> ReviewSummary:
    """Compare a completed review sheet with the gold labels.

    Args:
        sheet: CSV written by :func:`write_review_sample` and filled in by a reviewer.
        alerts: Current gold alerts.

    Returns:
        Counts and the IDs of alerts where the reviewer disagreed.

    Raises:
        GoldError: If the sheet is incomplete, refers to unknown alerts, or its
            labels no longer match the gold set.
    """
    gold = {a.alert_id: a for a in alerts}
    reviewed = agreed = 0
    disagreements: list[str] = []
    with sheet.open(encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            alert = gold.get(row["alert_id"])
            if (
                alert is None
                or alert.ground_truth.label != row["label"]
                or alert.rule.title != row["rule_title"]
            ):
                raise GoldError(
                    f"{sheet}: row {row['alert_id']} does not match the gold set; "
                    "regenerate the sample"
                )
            if row["reviewer_label"] not in {"true_positive", "false_positive"}:
                raise GoldError(f"{sheet}: {row['alert_id']} has no reviewer_label")
            reviewed += 1
            if row["reviewer_label"] == row["label"]:
                agreed += 1
            else:
                disagreements.append(row["alert_id"])
    return ReviewSummary(reviewed, agreed, tuple(disagreements))
