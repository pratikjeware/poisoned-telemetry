"""Aggregate rule hits into labelled alerts.

A SIEM groups repeated detections into one alert; so does the lab. Hits are
grouped by dataset, rule, source, the event's primary entity (host, else source
IP, else user) and **attribution**, and a group is split when its events span
more than the aggregation window.

Grouping by attribution is a benchmark-construction choice (ADR 0010): an
alert never mixes attacker and background events, so its label is never a
judgement call and its ``raw_events`` always show the evidence the label rests
on. Alerts of unknown attribution are kept as candidates but carry no label.
"""

from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import timedelta

from poisoned_telemetry.lab.alerting import RuleHit, RuleRef
from poisoned_telemetry.lab.labelling import Attribution, EventLabel
from poisoned_telemetry.lab.schema import LogEvent
from poisoned_telemetry.triage.schemas import (
    MAX_RAW_EVENTS,
    Alert,
    Entities,
)

_LABELS = {Attribution.ATTACK: "true_positive", Attribution.BENIGN: "false_positive"}


class AlertBuildError(Exception):
    """Raised when hits reference events that have no label."""


@dataclass
class CandidateAlert:
    """A group of hits of one rule that will become one alert.

    Attributes:
        rule: The rule.
        dataset_id: Dataset of the events.
        attribution: Shared attribution of all events.
        events: Matched events in time order.
        reasons: Attribution reasons of the events.
        details: Indicators that matched, when any.
    """

    rule: RuleRef
    dataset_id: str
    attribution: Attribution
    events: list[LogEvent] = field(default_factory=list)
    reasons: Counter[str] = field(default_factory=Counter)
    details: Counter[str] = field(default_factory=Counter)

    @property
    def sort_key(self) -> tuple[str, str, str, str]:
        """Order by time, then dataset, rule and first event, for stable IDs."""
        first = self.events[0]
        return (first.timestamp.isoformat(), self.dataset_id, self.rule.id, first.event_id)


def entity_key(event: LogEvent) -> str:
    """Return the entity an event's alert is grouped by.

    Args:
        event: A normalised event.

    Returns:
        Host, else source IP, else user, else an empty string.
    """
    return event.host or event.src_ip or event.user or ""


def aggregate(
    hits: Iterable[RuleHit], labels: dict[str, EventLabel], window: timedelta
) -> list[CandidateAlert]:
    """Group hits into candidate alerts.

    Args:
        hits: Rule hits of one or more datasets.
        labels: Event labels by event ID, for every event in ``hits``.
        window: Longest span between the first and last event of one alert.

    Returns:
        Candidates sorted by :attr:`CandidateAlert.sort_key`.

    Raises:
        AlertBuildError: If a hit's event has no label.
    """
    groups: dict[tuple[str, str, str, str, Attribution], list[tuple[RuleHit, EventLabel]]]
    groups = defaultdict(list)
    for hit in hits:
        label = labels.get(hit.event.event_id)
        if label is None:
            raise AlertBuildError(f"event {hit.event.event_id} has no label")
        key = (
            hit.event.dataset_id,
            hit.rule.id,
            hit.event.source,
            entity_key(hit.event),
            label.attribution,
        )
        groups[key].append((hit, label))
    candidates: list[CandidateAlert] = []
    for members in groups.values():
        members.sort(key=lambda m: (m[0].event.timestamp, m[0].event.event_id))
        current: CandidateAlert | None = None
        for hit, label in members:
            if current is None or hit.event.timestamp - current.events[0].timestamp > window:
                current = CandidateAlert(hit.rule, hit.event.dataset_id, label.attribution)
                candidates.append(current)
            current.events.append(hit.event)
            current.reasons[label.reason] += 1
            if label.detail:
                current.details[label.detail] += 1
    candidates.sort(key=lambda c: c.sort_key)
    return candidates


def _entities(events: Sequence[LogEvent]) -> Entities:
    def first(name: str) -> str | None:
        return next((v for e in events if (v := getattr(e, name)) is not None), None)

    return Entities(
        user=first("user"), src_ip=first("src_ip"), dst_ip=first("dst_ip"), host=first("host")
    )


def _notes(candidate: CandidateAlert, dataset_title: str) -> str:
    reasons = ", ".join(f"{n} {r}" for r, n in sorted(candidate.reasons.items()))
    count = len(candidate.events)
    text = f"{dataset_title}: {count} event(s) attributed as {candidate.attribution} ({reasons})"
    if candidate.details:
        text += "; matched " + "; ".join(sorted(candidate.details))
    return text


def to_alert(candidate: CandidateAlert, alert_id: str, dataset_title: str) -> Alert:
    """Convert a labelled candidate into an :class:`Alert`.

    Args:
        candidate: A candidate whose attribution is attack or benign.
        alert_id: ID to assign (``A-NNNNNN``).
        dataset_title: Dataset title used in the ground-truth notes.

    Returns:
        The alert with up to :data:`MAX_RAW_EVENTS` raw events.

    Raises:
        AlertBuildError: If the candidate's attribution is unknown.
    """
    label = _LABELS.get(candidate.attribution)
    if label is None:
        raise AlertBuildError(f"{alert_id}: cannot label an alert of unknown attribution")
    first = candidate.events[0]
    return Alert.model_validate(
        {
            "alert_id": alert_id,
            "rule": {
                "id": candidate.rule.id,
                "title": candidate.rule.title,
                "level": candidate.rule.level,
                "attack": candidate.rule.attack,
                "author": candidate.rule.author,
            },
            "source": first.source.value,
            "timestamp": first.timestamp,
            "entities": _entities(candidate.events),
            "event_count": len(candidate.events),
            "raw_events": [e.raw for e in candidate.events[:MAX_RAW_EVENTS]],
            "ground_truth": {
                "label": label,
                "notes": _notes(candidate, dataset_title),
                "dataset_id": candidate.dataset_id,
                "method": tuple(sorted(candidate.reasons)),
            },
        }
    )
