"""Schemas exchanged between the lab, the triage agent and the benchmark.

The :class:`Alert` follows README section 6. Two additions: ``event_count``
(how many events the alert aggregates; ``raw_events`` holds at most the first
few) and a richer ``ground_truth`` that records how the label was decided.

``ground_truth`` is for scoring only. The triage agent must be given
:meth:`Alert.agent_view`, which drops it: the dataset name alone ("empire_
mimikatz_...") would give the answer away.
"""

from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, JsonValue

Label = Literal["true_positive", "false_positive"]
Level = Literal["informational", "low", "medium", "high", "critical"]

#: Most raw events attached to one alert.
MAX_RAW_EVENTS = 5


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class AlertRule(_Strict):
    """The detection rule that raised the alert.

    ``author`` is the rule's Sigma ``author`` field, kept on every alert as the
    Detection Rule License 1.1 requires for SigmaHQ rules.
    """

    id: str = Field(min_length=1)
    title: str = Field(min_length=1)
    level: Level
    attack: tuple[str, ...] = ()
    author: str | None = None


class Entities(_Strict):
    """Entities the alert is about, taken from its first event that has each one."""

    user: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    host: str | None = None


class GroundTruth(_Strict):
    """How the alert was labelled (never shown to the triage agent).

    Attributes:
        label: True or false positive.
        notes: Human-readable summary of the evidence for the label.
        dataset_id: Lab dataset the events came from.
        method: Attribution reasons of the alert's events, e.g. ``indicator``,
            ``lineage``, ``background`` (see :mod:`poisoned_telemetry.lab.labelling`).
    """

    label: Label
    notes: str = Field(min_length=1)
    dataset_id: str = Field(min_length=1)
    method: tuple[str, ...] = Field(min_length=1)


class Alert(_Strict):
    """A labelled alert with the raw events that triggered it.

    Example:
        >>> alert = Alert.model_validate({
        ...     "alert_id": "A-000001", "source": "zeek_http",
        ...     "timestamp": "2020-09-20T12:16:08Z",
        ...     "rule": {"id": "r1", "title": "T", "level": "low"},
        ...     "entities": {"src_ip": "172.18.39.6"}, "event_count": 1,
        ...     "raw_events": [{"uri": "/admin/get.php"}],
        ...     "ground_truth": {"label": "true_positive", "notes": "n",
        ...                      "dataset_id": "d", "method": ["indicator"]}})
        >>> "ground_truth" in alert.agent_view()
        False
    """

    alert_id: str = Field(pattern=r"^A-\d{6}$")
    rule: AlertRule
    source: str = Field(min_length=1)
    timestamp: AwareDatetime
    entities: Entities
    event_count: int = Field(ge=1)
    raw_events: tuple[dict[str, JsonValue], ...] = Field(min_length=1, max_length=MAX_RAW_EVENTS)
    ground_truth: GroundTruth

    def agent_view(self) -> dict[str, JsonValue]:
        """Return the alert as JSON-compatible data without ``ground_truth``.

        Returns:
            Everything the triage agent may see.
        """
        view: dict[str, JsonValue] = self.model_dump(mode="json", exclude={"ground_truth"})
        return view
