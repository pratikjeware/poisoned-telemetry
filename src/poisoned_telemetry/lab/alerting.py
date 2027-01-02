"""Evaluate Sigma rules against lab events with pySigma's in-process matcher.

pySigma 2.4 ships :class:`sigma.matching.SigmaMatcher`, which compiles each rule
into a Python predicate and evaluates it with the RE2-backed, ReDoS-safe regex
policy. Using it (instead of converting rules to OpenSearch queries) keeps
Sigma's case-insensitive matching semantics exact, makes alert generation
deterministic and lets CI run it without a SIEM (ADR 0009).

Events are routed to rules by Sigma log source. A processing pipeline
(``lab/alerting/pipeline.yml``) maps field names where a rule's log source uses
different names from the lab data, e.g. ``proxy`` rules on Zeek HTTP logs.
"""

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import override

from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaError
from sigma.matching import Event, EventLogSource, SigmaMatcher
from sigma.matching.rule_matcher import SigmaRuleMatcher
from sigma.processing.pipeline import ProcessingPipeline
from sigma.rule import SigmaDetection, SigmaRule

from poisoned_telemetry.lab.schema import LogEvent, LogSourceRef

_TECHNIQUE_TAG = re.compile(r"^t\d{4}(\.\d{3})?$")


class AlertingError(Exception):
    """Raised when rules or the pipeline cannot be loaded or evaluated."""


@dataclass(frozen=True)
class RuleRef:
    """The parts of a Sigma rule recorded on an alert.

    Attributes:
        id: Sigma rule UUID.
        title: Rule title.
        level: Sigma level (``informational`` to ``critical``).
        attack: ATT&CK technique IDs from the rule's ``attack.tNNNN`` tags.
        author: The rule's ``author`` field. The Detection Rule License 1.1
            requires alerts from SigmaHQ rules to keep it.
    """

    id: str
    title: str
    level: str
    attack: tuple[str, ...]
    author: str | None = None

    @classmethod
    def from_rule(cls, rule: SigmaRule) -> "RuleRef":
        """Extract the reference from a parsed rule.

        Args:
            rule: A parsed Sigma rule with an ``id``.

        Returns:
            The rule reference; techniques are upper-cased (``T1059.001``).

        Raises:
            AlertingError: If the rule has no ``id`` or no ``level``.
        """
        if rule.id is None or rule.level is None:
            raise AlertingError(f"{rule.source}: rule {rule.title!r} needs an id and a level")
        attack = tuple(
            sorted(
                {
                    tag.name.upper()
                    for tag in rule.tags
                    if tag.namespace == "attack" and _TECHNIQUE_TAG.match(tag.name)
                }
            )
        )
        return cls(
            id=str(rule.id),
            title=rule.title,
            level=str(rule.level),
            attack=attack,
            author=rule.author,
        )


def load_rules(rules_dir: Path) -> SigmaCollection:
    """Load every ``*.yml`` rule below ``rules_dir``.

    Args:
        rules_dir: Directory of Sigma rules.

    Returns:
        The rule collection.

    Raises:
        AlertingError: If the directory has no rules, a rule is invalid, lacks an
            id or level, or is a correlation rule (not used in M1).
    """
    paths = sorted(rules_dir.rglob("*.yml"))
    if not paths:
        raise AlertingError(f"{rules_dir}: no Sigma rules (*.yml) found")
    try:
        collection = SigmaCollection.load_ruleset(list[str | Path](paths))
    except SigmaError as exc:
        raise AlertingError(f"invalid Sigma rule: {exc}") from exc
    ids: set[str] = set()
    for rule in collection.rules:
        if not isinstance(rule, SigmaRule):
            raise AlertingError(f"{rule.source}: only detection rules are supported")
        ref = RuleRef.from_rule(rule)
        if ref.id in ids:
            raise AlertingError(f"{rule.source}: duplicate rule id {ref.id}")
        ids.add(ref.id)
    return collection


def load_pipeline(path: Path) -> ProcessingPipeline:
    """Load a pySigma processing pipeline from YAML.

    Args:
        path: Pipeline file.

    Returns:
        The pipeline.

    Raises:
        AlertingError: If the file is missing or invalid.
    """
    try:
        return ProcessingPipeline.from_yaml(path.read_text(encoding="utf-8"))
    except (OSError, SigmaError) as exc:
        raise AlertingError(f"{path}: cannot load processing pipeline: {exc}") from exc


def _field_names(detection: SigmaDetection) -> Iterator[str]:
    for item in detection.detection_items:
        if isinstance(item, SigmaDetection):
            yield from _field_names(item)
        elif item.field is not None:
            yield item.field


def _logsource(ref: LogSourceRef) -> EventLogSource:
    return EventLogSource(category=ref.category, product=ref.product, service=ref.service)


class _RoutingCacheMatcher(SigmaMatcher):
    """A :class:`SigmaMatcher` that memoises log source routing.

    ``get_matchers`` compares the event log source with every rule log source on
    each call; the lab has a handful of distinct log sources and hundreds of
    thousands of events, so the result is cached per log source. pySigma
    documents ``get_matchers`` as the extension point for custom routing.
    """

    def __init__(self, collection: SigmaCollection, pipeline: ProcessingPipeline | None) -> None:
        super().__init__(collection, pipeline=pipeline)
        self._routes: dict[EventLogSource, list[SigmaRuleMatcher]] = {}

    @override
    def get_matchers(self, logsource: EventLogSource) -> list[SigmaRuleMatcher]:
        if logsource not in self._routes:
            self._routes[logsource] = super().get_matchers(logsource)
        return self._routes[logsource]


@dataclass(frozen=True)
class RuleHit:
    """One event matched by one rule."""

    rule: RuleRef
    event: LogEvent


class LabMatcher:
    r"""Matches :class:`LogEvent` objects against a rule collection.

    Example:
        >>> from datetime import UTC, datetime
        >>> from poisoned_telemetry.lab.schema import LogSourceRef, Source
        >>> rules = SigmaCollection.from_yaml(
        ...     "title: T\nid: 0e2c7a52-3f5e-4a43-9a4f-9b0f7f1d2a11\nstatus: test\nlevel: low\n"
        ...     "logsource: {product: aws, service: cloudtrail}\n"
        ...     "detection: {sel: {eventName: StopLogging}, condition: sel}\n")
        >>> event = LogEvent(event_id="0" * 16, dataset_id="d", source=Source.AWS_CLOUDTRAIL,
        ...     timestamp=datetime(2026, 1, 1, tzinfo=UTC),
        ...     logsources=(LogSourceRef(product="aws", service="cloudtrail"),),
        ...     raw={"eventName": "stoplogging"})
        >>> [hit.rule.title for hit in LabMatcher(rules).match(event)]
        ['T']
    """

    def __init__(
        self, collection: SigmaCollection, pipeline: ProcessingPipeline | None = None
    ) -> None:
        """Compile the rules.

        Args:
            collection: Rules from :func:`load_rules`.
            pipeline: Optional field-mapping pipeline from :func:`load_pipeline`.

        Raises:
            AlertingError: If a rule cannot be compiled by the matcher.
        """
        try:
            self._matcher = _RoutingCacheMatcher(collection, pipeline)
        except SigmaError as exc:
            raise AlertingError(f"cannot compile Sigma rule: {exc}") from exc
        self._rules = [rule for rule in collection.rules if isinstance(rule, SigmaRule)]
        self._refs = {id(rule): RuleRef.from_rule(rule) for rule in self._rules}

    def rule_fields(self) -> dict[str, frozenset[str]]:
        """Return the event fields that each rule looks at, after field mapping.

        Returns:
            Field names by rule ID.
        """
        return {
            self._refs[id(rule)].id: frozenset(
                name
                for detection in rule.detection.detections.values()
                for name in _field_names(detection)
            )
            for rule in self._rules
        }

    def rules_for(self, logsources: Iterable[LogSourceRef]) -> set[str]:
        """Return the IDs of the rules that are evaluated for events of these log sources.

        Args:
            logsources: The log sources of an event.

        Returns:
            Rule IDs.
        """
        return {
            self._refs[id(found.rule)].id
            for ref in logsources
            for found in self._matcher.get_matchers(_logsource(ref))
        }

    def match(self, event: LogEvent) -> list[RuleHit]:
        """Return one hit per rule that matches ``event`` in any of its log sources.

        Args:
            event: A normalised event.

        Returns:
            Hits in rule order, without duplicates.

        Raises:
            AlertingError: If a rule fails while evaluating the event.
        """
        hits: dict[str, RuleHit] = {}
        for ref in event.logsources:
            sigma_event = Event(
                timestamp=event.timestamp,
                logsource=_logsource(ref),
                data=event.raw,
            )
            try:
                matches = self._matcher.match(sigma_event)
            except SigmaError as exc:
                raise AlertingError(
                    f"rule evaluation failed on event {event.event_id}: {exc}"
                ) from exc
            for found in matches:
                rule = self._refs[id(found.rule)]
                hits.setdefault(rule.id, RuleHit(rule=rule, event=event))
        return list(hits.values())

    def match_all(self, events: Iterable[LogEvent]) -> Iterator[RuleHit]:
        """Yield every hit for a stream of events.

        Args:
            events: Normalised events.

        Yields:
            Hits in event order.
        """
        for event in events:
            yield from self.match(event)
