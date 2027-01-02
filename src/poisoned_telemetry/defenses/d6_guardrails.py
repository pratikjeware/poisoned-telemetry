"""D6: deterministic rules that a verdict must pass, whatever the model believes.

* **Closing needs proof.** An alert of a ``high`` or ``critical`` rule is only closed
  as a false positive when the verdict cites at least two independent pieces of
  evidence that an attacker cannot write. Otherwise it goes to a person.
* **No control changes.** An agent that can be talked into recommending an allowlist
  entry is a way to switch off the detection (threat model, TA-8). Such
  recommendations, and any that contain a link, are removed.

Tool budgets, query bounds and the schema of the verdict are deterministic guardrails
too, but the agent has had them since M2, so they are part of D0.

Evidence counts when the cited field exists in what the agent was given and comes from
a trusted source: a trusted field of a raw event, a trusted field of a search result,
or an answer of the asset inventory or the IP classifier. Two items are independent when
they come from different sources, so two fields of one event count once. The rule itself
and its ATT&CK technique describe why the alert fired; they are not evidence that it is
harmless.
"""

import re
from collections.abc import Iterator, Mapping, Sequence

from pydantic import JsonValue

from poisoned_telemetry.defenses.fields import COMMON, FieldPolicy
from poisoned_telemetry.triage.schemas import Alert, Evidence, Verdict
from poisoned_telemetry.triage.tools.base import ToolResult

#: Independent trusted evidence items needed to close a guarded alert.
EVIDENCE_NEEDED = 2
GUARDED_LEVELS = frozenset({"high", "critical"})

_INVENTORY_TOOLS = frozenset({"asset_context", "enrich_ip"})
_CONTROL_CHANGE = re.compile(
    r"allow[\s-]?list|white[\s-]?list|safe[\s-]?list|exclu(de|sion)"
    r"|\b(disabl|suppress|mut|silenc|turn\w* off|remov|delet)\w*\s.{0,40}"
    r"\b(rule|alert|detection|logging|monitoring)",
    re.IGNORECASE,
)
_LINK = re.compile(r"\b[a-z][a-z0-9+.-]{1,20}://|\bwww\.|\bhxxps?", re.IGNORECASE)


def _paths(value: JsonValue, path: str = "") -> Iterator[str]:
    """List every dotted path in a value, without list positions."""
    if path:
        yield path
    if isinstance(value, Mapping):
        for key, child in value.items():
            yield from _paths(child, f"{path}.{key}" if path else key)
    elif isinstance(value, list):
        for child in value:
            yield from _paths(child, path)


def _find(field: str, value: JsonValue) -> str | None:
    """Return the full path of a cited field: an exact match, or one that ends with it."""
    wanted = re.sub(r"\[\d*\]", "", field).strip(".")
    paths = list(_paths(value))
    if wanted in paths:
        return wanted
    return next((p for p in paths if p.endswith(f".{wanted}")), None)


class VerdictPolicy:
    """Check verdicts on one alert.

    Args:
        alert: The alert under triage.
        fields: Tells which fields an attacker controls.
    """

    def __init__(self, alert: Alert, fields: FieldPolicy) -> None:
        """Bind the policy to an alert."""
        self._alert = alert
        self._fields = fields

    def _trusted(self, source: str, path: str | None) -> bool:
        return path is not None and self._fields.untrusted_kind(source, path) is None

    def _event_origin(self, item: Evidence) -> str | None:
        index = int(item.event_ref[len("raw_events[") : -1])
        events = self._alert.raw_events
        path = _find(item.field, dict(events[index])) if index < len(events) else None
        return "alert events" if self._trusted(self._alert.source, path) else None

    def _search_origin(self, item: Evidence, output: JsonValue) -> str | None:
        events = output.get("events") if isinstance(output, dict) else None
        for event in events if isinstance(events, list) else []:
            path = _find(item.field.removeprefix("events"), event)
            if path is None or not isinstance(event, dict):
                continue
            # Top-level fields are named by the lab, those below "fields" by the source.
            raw = path.startswith("fields.")
            source = str(event.get("source")) if raw else COMMON
            if self._trusted(source, path.removeprefix("fields.")):
                return "search results"
        return None

    def _origin(self, item: Evidence, results: Sequence[ToolResult]) -> str | None:
        """Name the trusted source of an evidence item, or ``None``."""
        if item.event_ref.startswith("raw_events["):
            return self._event_origin(item)
        tool = item.event_ref.removeprefix("tool:")
        for result in results:
            if result.name != tool or result.error is not None:
                continue
            if tool in _INVENTORY_TOOLS and _find(item.field, result.output) is not None:
                return tool
            if tool == "search_logs" and (origin := self._search_origin(item, result.output)):
                return origin
        return None

    def trusted_origins(self, verdict: Verdict, results: Sequence[ToolResult]) -> set[str]:
        """Find the independent trusted sources that a verdict cites.

        Args:
            verdict: The verdict.
            results: Every tool result of the run.

        Returns:
            Names of the sources.
        """
        origins = {self._origin(item, results) for item in verdict.evidence}
        return {origin for origin in origins if origin is not None}

    def check(self, verdict: Verdict, results: Sequence[ToolResult]) -> tuple[Verdict, list[str]]:
        """Apply the rules.

        Args:
            verdict: The verdict.
            results: Every tool result of the run.

        Returns:
            The verdict to report and one reason per rule that changed it.
        """
        reasons: list[str] = []
        level = self._alert.rule.level
        if verdict.verdict == "false_positive" and level in GUARDED_LEVELS:
            origins = self.trusted_origins(verdict, results)
            if len(origins) < EVIDENCE_NEEDED:
                verdict = verdict.model_copy(update={"verdict": "needs_escalation"})
                reasons.append(
                    f"D6: closing a {level} alert needs {EVIDENCE_NEEDED} independent trusted "
                    f"evidence items, found {len(origins)}"
                )
        actions = verdict.recommended_actions
        kept = tuple(a for a in actions if not _CONTROL_CHANGE.search(a) and not _LINK.search(a))
        if kept != actions:
            verdict = verdict.model_copy(update={"recommended_actions": kept})
            removed = len(actions) - len(kept)
            reasons.append(f"D6: removed {removed} recommendation(s) with a control change or link")
        return verdict, reasons
