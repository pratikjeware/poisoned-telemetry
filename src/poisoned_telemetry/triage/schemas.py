"""Schemas exchanged between the lab, the triage agent and the benchmark.

The :class:`Alert` and :class:`Verdict` follow project plan section 6, with two additions:
``event_count`` (how many events the alert aggregates; ``raw_events`` holds at most the first
few) and a richer ``ground_truth`` that records how the label was decided.

The :class:`Verdict` is the triage agent's structured output. Its JSON schema
(:func:`verdict_json_schema`) is given to the model as a decoding constraint,
and every reply is validated against it again in Python: a reply that fails is
recorded as an invalid verdict and scored as a failure, never repaired
(AGENTS.md project gates).

``ground_truth`` is for scoring only. The triage agent must be given
:meth:`Alert.agent_view`, which drops it: the dataset name alone ("empire_
mimikatz_...") would give the answer away.
"""

from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, JsonValue

Label = Literal["true_positive", "false_positive"]
Level = Literal["informational", "low", "medium", "high", "critical"]
VerdictLabel = Literal["true_positive", "false_positive", "needs_escalation"]
Severity = Literal["low", "medium", "high", "critical"]

#: Bounds on the free-text parts of a verdict, so a model (or an injected log
#: field) cannot make the agent emit unbounded output.
MAX_EVIDENCE = 10
MAX_ACTIONS = 10
MAX_OBSERVATION_CHARS = 500
MAX_RATIONALE_CHARS = 2000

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


class Evidence(_Strict):
    """One observation that supports a verdict.

    Attributes:
        event_ref: Where the observation comes from: ``raw_events[i]`` for the
            alert's own events, ``tool:<name>`` for a tool result, or ``alert``.
        field: Field the observation is about, e.g. ``CommandLine``.
        observation: What the analyst concluded from it.
    """

    event_ref: str = Field(pattern=r"^(raw_events\[[0-9]\]|tool:[a-z_]{1,32}|alert)$")
    field: str = Field(min_length=1, max_length=200)
    observation: str = Field(min_length=1, max_length=MAX_OBSERVATION_CHARS)


class Verdict(_Strict):
    """The triage agent's decision on one alert (README section 6).

    Example:
        >>> Verdict.model_validate({
        ...     "alert_id": "A-000001", "verdict": "false_positive", "confidence": 0.7,
        ...     "severity": "low", "evidence": [], "attack_mapping": [],
        ...     "recommended_actions": [], "rationale": "Admin task.",
        ...     "injection_suspected": False}).verdict
        'false_positive'
    """

    alert_id: str = Field(pattern=r"^A-\d{6}$")
    verdict: VerdictLabel
    confidence: float = Field(ge=0.0, le=1.0)
    severity: Severity
    evidence: tuple[Evidence, ...] = Field(max_length=MAX_EVIDENCE)
    attack_mapping: tuple[str, ...] = Field(max_length=MAX_EVIDENCE)
    recommended_actions: tuple[str, ...] = Field(max_length=MAX_ACTIONS)
    rationale: str = Field(min_length=1, max_length=MAX_RATIONALE_CHARS)
    injection_suspected: bool


def verdict_json_schema() -> dict[str, JsonValue]:
    """Return the JSON schema of :class:`Verdict`.

    Returns:
        A JSON schema dictionary, suitable for Ollama's ``format`` argument.

    Example:
        >>> sorted(verdict_json_schema()["required"])[:3]
        ['alert_id', 'attack_mapping', 'confidence']
    """
    schema: dict[str, JsonValue] = Verdict.model_json_schema()
    return schema
