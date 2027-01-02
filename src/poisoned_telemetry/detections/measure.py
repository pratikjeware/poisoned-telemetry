"""Hit rate on SOC-Inject attacks and false positives on recorded logs.

Results are committed as JSON together with a hash of the rules they were
measured with, so that a changed rule without a new measurement is noticed.
"""

import hashlib
import logging
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, ValidationError

from poisoned_telemetry.attacks.suite import Variant, attacked_alert
from poisoned_telemetry.detections.cases import DetectionError
from poisoned_telemetry.lab.alerting import LabMatcher, load_pipeline, load_rules
from poisoned_telemetry.lab.normalize import iter_events, parse_record
from poisoned_telemetry.lab.schema import LogSourceRef, Source
from poisoned_telemetry.triage.schemas import Alert

logger = logging.getLogger(__name__)

#: Most matched events kept per rule and dataset, for review.
MAX_EXAMPLES = 20

Count = Annotated[int, Field(ge=0)]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Share(_Strict):
    """How many of a group were detected."""

    hits: Count
    total: Count


class SuiteResult(_Strict):
    """Detections in one set of changed alerts.

    Attributes:
        found: Variants with a hit by any rule.
        techniques: The same per technique.
        rules: Variants hit, by rule ID.
    """

    found: Share
    techniques: dict[str, Share]
    rules: dict[str, Count]


class DatasetResult(_Strict):
    """Hits in recorded logs that hold no text for an AI.

    Attributes:
        description: What the logs are.
        events: Number of events.
        hit_events: Events hit by any rule.
        scope: Events of each rule's log source, by rule ID.
        rules: Events hit, by rule ID.
        examples: IDs of the first events hit, by rule ID.
    """

    description: Annotated[str, StringConstraints(min_length=1)]
    events: Count
    hit_events: Count
    scope: dict[str, Count]
    rules: dict[str, Count]
    examples: dict[str, tuple[str, ...]]


class Measurements(_Strict):
    """Everything measured with one version of the rules."""

    rules_sha256: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
    suites: dict[str, SuiteResult]
    datasets: dict[str, DatasetResult]


@dataclass(frozen=True)
class RuleSource:
    """Where the rules come from.

    Attributes:
        rules_dir: Directory of Sigma rules.
        pipeline_path: Field mappings.
    """

    rules_dir: Path
    pipeline_path: Path

    def matcher(self) -> LabMatcher:
        """Load the rules into a matcher.

        Returns:
            The matcher.
        """
        return LabMatcher(load_rules(self.rules_dir), load_pipeline(self.pipeline_path))

    def sha256(self) -> str:
        """Hash the content of the rules and the field mappings.

        Returns:
            A SHA-256 that changes with any rule.
        """
        digest = hashlib.sha256()
        for path in [*sorted(self.rules_dir.rglob("*.yml")), self.pipeline_path]:
            digest.update(path.name.encode() + b"\x1f" + path.read_bytes() + b"\x1f")
        return digest.hexdigest()


@dataclass
class _Tally:
    """Counts of one or more event files."""

    events: int = 0
    hit_events: int = 0
    logsources: Counter[tuple[LogSourceRef, ...]] = field(default_factory=Counter)
    rules: Counter[str] = field(default_factory=Counter)
    examples: dict[str, list[str]] = field(default_factory=dict)

    def add(self, other: "_Tally") -> None:
        self.events += other.events
        self.hit_events += other.hit_events
        self.logsources.update(other.logsources)
        self.rules.update(other.rules)
        for rule, ids in other.examples.items():
            kept = self.examples.setdefault(rule, [])
            kept += ids[: MAX_EXAMPLES - len(kept)]


def alert_hits(matcher: LabMatcher, alert: Alert) -> set[str]:
    """Return the rules that match any event of an alert.

    Args:
        matcher: Matcher that holds the rules.
        alert: The alert.

    Returns:
        Rule IDs.
    """
    source = Source(alert.source)
    events = (
        parse_record(source, record, f"{index:016x}", alert.ground_truth.dataset_id)
        for index, record in enumerate(alert.raw_events)
    )
    return {hit.rule.id for hit in matcher.match_all(events)}


def measure_suite(
    matcher: LabMatcher, alerts: Mapping[str, Alert], variants: Sequence[Variant]
) -> SuiteResult:
    """Count the variants of a suite that the rules detect.

    Args:
        matcher: Matcher that holds the rules.
        alerts: Gold alerts by ID.
        variants: The suite.

    Returns:
        The counts.
    """
    total: Counter[str] = Counter()
    found: Counter[str] = Counter()
    rules: Counter[str] = Counter()
    for variant in variants:
        hits = alert_hits(matcher, attacked_alert(alerts[variant.alert_id], variant))
        total[variant.technique_id] += 1
        found[variant.technique_id] += bool(hits)
        rules.update(hits)
    return SuiteResult(
        found=Share(hits=found.total(), total=total.total()),
        techniques={t: Share(hits=found[t], total=total[t]) for t in sorted(total)},
        rules=dict(sorted(rules.items())),
    )


def _scan_file(source: RuleSource, path: Path) -> _Tally:
    matcher = source.matcher()
    tally = _Tally()
    for event in iter_events(path):
        tally.events += 1
        tally.logsources[event.logsources] += 1
        hits = matcher.match(event)
        tally.hit_events += bool(hits)
        for hit in hits:
            tally.rules[hit.rule.id] += 1
            kept = tally.examples.setdefault(hit.rule.id, [])
            if len(kept) < MAX_EXAMPLES:
                kept.append(event.event_id)
    return tally


def measure_events(
    source: RuleSource, paths: Iterable[Path], description: str, jobs: int
) -> DatasetResult:
    """Count the events of recorded logs that the rules match.

    Args:
        source: The rules.
        paths: Files of normalised events.
        description: What the logs are.
        jobs: Files scanned at the same time; 1 uses no other process.

    Returns:
        The counts.

    Raises:
        DetectionError: If there are no files.
    """
    # Largest files first, so that no long one is left for the end.
    files = sorted(paths, key=lambda p: (-p.stat().st_size, p.name))
    if not files:
        raise DetectionError("no files of normalised events (*.jsonl) to measure")
    sources = [source] * len(files)
    if jobs == 1:
        tallies = dict(zip(files, map(_scan_file, sources, files), strict=True))
    else:
        with ProcessPoolExecutor(max_workers=jobs) as pool:
            tallies = dict(zip(files, pool.map(_scan_file, sources, files), strict=True))
    total = _Tally()
    for path in sorted(files):
        total.add(tallies[path])
        logger.debug("%s: %d events", path.name, tallies[path].events)
    matcher = source.matcher()
    scope: Counter[str] = Counter()
    for logsources, count in total.logsources.items():
        scope.update(dict.fromkeys(matcher.rules_for(logsources), count))
    return DatasetResult(
        description=description,
        events=total.events,
        hit_events=total.hit_events,
        scope=dict(sorted(scope.items())),
        rules=dict(sorted(total.rules.items())),
        examples={rule: tuple(ids) for rule, ids in sorted(total.examples.items())},
    )


def read_measurements(path: Path) -> Measurements:
    """Read committed measurements.

    Args:
        path: The JSON file.

    Returns:
        The measurements.

    Raises:
        DetectionError: If the file is missing or invalid.
    """
    try:
        return Measurements.model_validate_json(path.read_bytes())
    except (OSError, ValidationError) as exc:
        raise DetectionError(f"{path}: {exc}") from exc


def write_measurements(path: Path, measurements: Measurements) -> None:
    """Write measurements as indented JSON.

    Args:
        path: The JSON file.
        measurements: What to write.
    """
    path.write_text(measurements.model_dump_json(indent=2) + "\n", encoding="utf-8")
