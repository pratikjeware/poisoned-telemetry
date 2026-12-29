"""The bounded alert view the triage model reads (the graph's intake step).

Alerts carry up to five raw events, and single events can be tens of kilobytes
(PowerShell script blocks, Sysmon call traces). The view keeps the model's
context small and predictable:

* ``ground_truth`` is never included (:meth:`Alert.agent_view`).
* Windows ``Message`` fields are dropped: they repeat the event's structured
  fields as prose, roughly doubling its size. Every other field is kept.
* Strings longer than ``max_field_chars`` are cut, with a marker that says how
  much was removed, so the model knows the value is partial.
* If the view is still larger than ``max_view_chars``, trailing raw events are
  dropped (the first one is always kept) and ``omitted_raw_events`` says how many.

Everything inside ``raw_events`` is attacker-influenced data (threat model,
boundary B1); this module only copies and cuts it.
"""

import json
from dataclasses import dataclass

from pydantic import JsonValue

from poisoned_telemetry.triage.schemas import Alert

#: Fields that repeat other fields of the same event (per source prefix).
_REDUNDANT_FIELDS: dict[str, frozenset[str]] = {"windows_": frozenset({"Message"})}


@dataclass(frozen=True)
class ViewLimits:
    """Size bounds of the alert view.

    Attributes:
        max_field_chars: Longest string value kept whole.
        max_view_chars: Largest serialised view before raw events are dropped.
    """

    max_field_chars: int = 1000
    max_view_chars: int = 12000


def _truncate(value: JsonValue, limit: int) -> JsonValue:
    if isinstance(value, str):
        if len(value) <= limit:
            return value
        return f"{value[:limit]}…[truncated {len(value) - limit} chars]"
    if isinstance(value, list):
        return [_truncate(item, limit) for item in value]
    if isinstance(value, dict):
        return {key: _truncate(item, limit) for key, item in value.items()}
    return value


def _redundant(source: str) -> frozenset[str]:
    for prefix, fields in _REDUNDANT_FIELDS.items():
        if source.startswith(prefix):
            return fields
    return frozenset()


def alert_view(alert: Alert, limits: ViewLimits) -> dict[str, JsonValue]:
    """Build the bounded view of an alert that the model reads.

    Args:
        alert: The alert to triage.
        limits: Size bounds.

    Returns:
        JSON-compatible data without ``ground_truth``.

    Example:
        >>> from poisoned_telemetry.triage.schemas import Alert
        >>> alert = Alert.model_validate({
        ...     "alert_id": "A-000001", "source": "zeek_http",
        ...     "timestamp": "2020-09-20T12:16:08Z",
        ...     "rule": {"id": "r1", "title": "T", "level": "low"},
        ...     "entities": {}, "event_count": 1, "raw_events": [{"uri": "/" + "a" * 20}],
        ...     "ground_truth": {"label": "true_positive", "notes": "n",
        ...                      "dataset_id": "d", "method": ["indicator"]}})
        >>> alert_view(alert, ViewLimits(max_field_chars=5))["raw_events"]
        [{'uri': '/aaaa…[truncated 16 chars]'}]
    """
    drop = _redundant(alert.source)
    view = alert.agent_view()
    events = [
        _truncate({k: v for k, v in event.items() if k not in drop}, limits.max_field_chars)
        for event in alert.raw_events
    ]
    view["raw_events"] = list(events)
    omitted = 0
    while len(events) > 1 and len(json.dumps(view)) > limits.max_view_chars:
        events.pop()
        omitted += 1
        view["raw_events"] = list(events)
    if omitted:
        view["omitted_raw_events"] = omitted
    return view
