"""Hit rate on SOC-Inject attacks and false positives on recorded logs.

Results are committed as JSON together with a hash of the rules they were
measured with, so that a changed rule without a new measurement is noticed.
"""

import hashlib
import json
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from concurrent.futures import ProcessPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, JsonValue, StringConstraints, ValidationError

from poisoned_telemetry.attacks.suite import Variant, attacked_alert
from poisoned_telemetry.detections.cases import DetectionError
from poisoned_telemetry.detections.readers import LogFile, read_log
from poisoned_telemetry.lab.alerting import LabMatcher, RuleRef, load_pipeline, load_rules
from poisoned_telemetry.lab.manifest import field_values
from poisoned_telemetry.lab.normalize import parse_record
from poisoned_telemetry.lab.schema import LogEvent, LogSourceRef, Source
from poisoned_telemetry.triage.schemas import Alert

#: Most matched events per rule and file that are kept for review.
MAX_MATCHES = 200
#: Most outcomes remembered while a file is scanned.
MAX_REMEMBERED = 100_000
#: Fields that select events but hold no text.
_CONDITION_FIELDS = {"EventID"}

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
        events: Number of events.
        hit_events: Events hit by any rule.
        scope: Events with a field that the rule searches, by rule ID.
        rules: Events hit, by rule ID.
    """

    events: Count
    hit_events: Count
    scope: dict[str, Count]
    rules: dict[str, Count]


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


@dataclass(frozen=True)
class Match:
    """An event of recorded logs that a rule matched, for review by a person.

    Attributes:
        rule: Title of the rule.
        file: Directory and name of the log file.
        record: Number of the record in the file, from 1.
        raw: The record.
    """

    rule: str
    file: str
    record: int
    raw: dict[str, JsonValue]


@dataclass
class _Tally:
    """Counts of one or more event files."""

    events: int = 0
    hit_events: int = 0
    scope: Counter[str] = field(default_factory=Counter)
    rules: Counter[str] = field(default_factory=Counter)
    matches: list[Match] = field(default_factory=list)

    def add(self, other: "_Tally") -> None:
        self.events += other.events
        self.hit_events += other.hit_events
        self.scope.update(other.scope)
        self.rules.update(other.rules)
        self.matches += other.matches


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


class _Scanner:
    """Matches events, remembering the outcome for field values seen before.

    Logs repeat themselves, and a rule's outcome depends only on the log source and on
    the fields that the rule looks at.
    """

    def __init__(self, source: RuleSource) -> None:
        self._matcher = source.matcher()
        self._fields = self._matcher.rule_fields()
        self._routes: dict[tuple[LogSourceRef, ...], tuple[dict[str, frozenset[str]], list[str]]]
        self._routes = {}
        self._seen: dict[object, tuple[RuleRef, ...]] = {}

    def scan(self, event: LogEvent) -> tuple[list[str], tuple[RuleRef, ...]]:
        """Return the rules with something to search in the event, and those that match."""
        if event.logsources not in self._routes:
            fields = {i: self._fields[i] for i in self._matcher.rules_for(event.logsources)}
            self._routes[event.logsources] = (fields, sorted(set().union(*fields.values())))
        rules, names = self._routes[event.logsources]
        values = {name: tuple(found) for name in names if (found := field_values(event.raw, name))}
        searched = values.keys() - _CONDITION_FIELDS
        scope = [ident for ident, fields in rules.items() if searched & fields]
        key = (event.logsources, tuple(values.items()))
        if key not in self._seen:
            if len(self._seen) >= MAX_REMEMBERED:
                self._seen.clear()
            self._seen[key] = tuple(hit.rule for hit in self._matcher.match(event))
        return scope, self._seen[key]


def _scan_file(source: RuleSource, log: LogFile) -> _Tally:
    scanner = _Scanner(source)
    tally = _Tally()
    for number, event in read_log(log):
        tally.events += 1
        scope, hits = scanner.scan(event)
        tally.scope.update(scope)
        tally.hit_events += bool(hits)
        for rule in hits:
            tally.rules[rule.id] += 1
            if tally.rules[rule.id] <= MAX_MATCHES:
                tally.matches.append(Match(rule.title, log.name, number, event.raw))
    return tally


def measure_logs(
    source: RuleSource, logs: Sequence[LogFile], jobs: int
) -> tuple[DatasetResult, list[Match]]:
    """Count the events of recorded logs that the rules match.

    Args:
        source: The rules.
        logs: The log files.
        jobs: Files read at the same time; 1 uses no other process.

    Returns:
        The counts, and the matched events for review.

    Raises:
        DetectionError: If a log cannot be read.
    """
    # Largest files first, so that no long one is left for the end.
    ordered = sorted(logs, key=lambda log: (-log.path.stat().st_size, log.name, log.shard))
    sources = [source] * len(ordered)
    total = _Tally()
    if jobs == 1:
        tallies = list(map(_scan_file, sources, ordered))
    else:
        with ProcessPoolExecutor(max_workers=jobs) as pool:
            tallies = list(pool.map(_scan_file, sources, ordered))
    for tally in tallies:
        total.add(tally)
    result = DatasetResult(
        events=total.events,
        hit_events=total.hit_events,
        scope=dict(sorted(total.scope.items())),
        rules=dict(sorted(total.rules.items())),
    )
    return result, sorted(total.matches, key=lambda m: (m.rule, m.file, m.record))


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


def write_matches(path: Path, matches: Iterable[Match]) -> None:
    """Write matched events as JSON lines, for review.

    Args:
        path: Output file, outside version control.
        matches: The events.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for match in matches:
            handle.write(json.dumps(asdict(match)) + "\n")
