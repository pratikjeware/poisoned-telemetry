"""Combine defenses into the guard of one alert (``--defense D1,D5,D6``).

A defense set has two halves:

* **Reading** defenses (D1 to D4) change what the model sees. D1, D3 and D4 replace a
  text; together, their replacements are merged into one. D2 marks the texts that are
  still shown.
* **Verdict** defenses (D5, D6) run after the model and never call one. A set that
  differs only in these therefore needs no new model calls: :attr:`DefenseSet.reading`
  names the runs whose cache it can share.
"""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Self

from pydantic import JsonValue

from poisoned_telemetry.defenses import (
    d1_field_quarantine,
    d3_structured_view,
    d4_dual_llm,
)
from poisoned_telemetry.defenses.d1_field_quarantine import ReadRawFieldTool
from poisoned_telemetry.defenses.d2_spotlighting import Marker
from poisoned_telemetry.defenses.d3_structured_view import account_name
from poisoned_telemetry.defenses.d4_dual_llm import QuarantinedReader
from poisoned_telemetry.defenses.d5_injection_detector import InjectionDetector, escalate
from poisoned_telemetry.defenses.d6_guardrails import VerdictPolicy
from poisoned_telemetry.defenses.fields import COMMON, DefenseError, FieldPolicy, Kind, Untrusted
from poisoned_telemetry.triage.hooks import Guard, PassThrough, Review
from poisoned_telemetry.triage.llm import ChatReply
from poisoned_telemetry.triage.schemas import Alert, Verdict
from poisoned_telemetry.triage.tools.assets import Cmdb
from poisoned_telemetry.triage.tools.base import Tool, ToolResult


class DefenseId(StrEnum):
    """The defenses of project plan section 8."""

    D1 = "D1"
    D2 = "D2"
    D3 = "D3"
    D4 = "D4"
    D5 = "D5"
    D6 = "D6"


VERDICT_DEFENSES = frozenset({DefenseId.D5, DefenseId.D6})
#: Defenses that show the model something else instead of the text.
_REPLACING = frozenset({DefenseId.D1, DefenseId.D3, DefenseId.D4})
#: Name of the empty set: the agent without defenses.
UNDEFENDED = "D0"


@dataclass(frozen=True)
class DefenseSet:
    """A combination of defenses.

    Attributes:
        ids: The defenses; empty for D0.
    """

    ids: frozenset[DefenseId] = frozenset()

    @classmethod
    def parse(cls, text: str) -> Self:
        """Read a ``--defense`` value.

        Args:
            text: ``D0``, or defense IDs separated by commas or plus signs.

        Returns:
            The set.

        Raises:
            DefenseError: If an ID is unknown, or D0 is combined with another.

        Example:
            >>> DefenseSet.parse("D6,D1").name
            'D1+D6'
        """
        parts = [part.strip().upper() for part in text.replace("+", ",").split(",")]
        if parts == [UNDEFENDED]:
            return cls()
        try:
            return cls(frozenset(DefenseId(part) for part in parts))
        except ValueError as exc:
            known = ", ".join(DefenseId)
            raise DefenseError(
                f"unknown defense set {text!r}: use D0, or a list of {known}"
            ) from exc

    @property
    def name(self) -> str:
        """Canonical name, used for run directories."""
        return "+".join(sorted(self.ids)) or UNDEFENDED

    @property
    def reading(self) -> "DefenseSet":
        """The part of the set that changes what the model sees."""
        return DefenseSet(self.ids - VERDICT_DEFENSES)


@dataclass(frozen=True)
class DefenseData:
    """What the defenses need besides the alert.

    Attributes:
        fields: Who controls each log field.
        detector: The injection detector.
        inventory: The asset inventory.
        key: Secret key of the datamark.
    """

    fields: FieldPolicy
    detector: InjectionDetector
    inventory: Cmdb
    key: str


class VerdictGuard(PassThrough):
    """Apply D5 and D6. The model reads exactly what the undefended agent reads.

    Args:
        defenses: Defenses to apply.
        data: Field policy, detector, inventory and key.
        alert: The alert under triage.
    """

    def __init__(self, defenses: DefenseSet, data: DefenseData, alert: Alert) -> None:
        """Bind the policy to the alert."""
        self._ids = defenses.ids
        self._data = data
        self._alert = alert
        self._policy = VerdictPolicy(alert, data.fields)

    def _seen(self, results: Sequence[ToolResult]) -> list[Untrusted]:
        """List the attacker-controlled strings the run has touched."""
        fields, alert = self._data.fields, self._alert
        found = [item for event in alert.raw_events for item in fields.collect(alert.source, event)]
        for result in results:
            for event in _search_events(result) or []:
                found += _collect_hit(fields, event)
        return found

    def review(self, verdict: Verdict, results: Sequence[ToolResult]) -> Review:
        """Apply D5, then D6."""
        reasons: list[str] = []
        if DefenseId.D5 in self._ids:
            detections = self._data.detector.scan(self._seen(results))
            verdict = escalate(verdict, detections)
            hits = dict.fromkeys(f"D5: {d.path} matches {', '.join(d.rules)}" for d in detections)
            reasons += hits
        if DefenseId.D6 in self._ids:
            verdict, changes = self._policy.check(verdict, results)
            reasons += changes
        return Review(verdict, tuple(reasons))


class ReadingGuard(VerdictGuard):
    """Apply D1 to D4 to everything the model reads, then D5 and D6.

    Args:
        defenses: Defenses to apply.
        data: Field policy, detector, inventory and key.
        alert: The alert under triage.
        reader: The quarantined model; required for D4.

    Raises:
        DefenseError: If D4 is requested without a reader.
    """

    def __init__(
        self,
        defenses: DefenseSet,
        data: DefenseData,
        alert: Alert,
        reader: QuarantinedReader | None = None,
    ) -> None:
        """Prepare the defenses for the alert."""
        super().__init__(defenses, data, alert)
        if DefenseId.D4 in self._ids and reader is None:
            raise DefenseError("D4 needs a quarantined reader")
        self._reader = reader if DefenseId.D4 in self._ids else None
        self._marker = Marker.for_alert(alert.alert_id, data.key)
        self._replies: list[ChatReply] = []
        self._accounts: dict[str, str] = {}

    @property
    def system_note(self) -> str:
        """Explain what the active defenses changed in the input."""
        notes = {
            DefenseId.D1: d1_field_quarantine.NOTE,
            DefenseId.D2: self._marker.note(),
            DefenseId.D3: d3_structured_view.NOTE,
            DefenseId.D4: d4_dual_llm.NOTE,
        }
        return "\n\n".join(note for name, note in notes.items() if name in self._ids)

    def _show(self, item: Untrusted) -> JsonValue:
        """Replace one attacker-controlled string."""
        if item.kind is Kind.USER and self._ids & _REPLACING:
            name = account_name(item.value, self._data.inventory)
            self._accounts.setdefault(name, item.value)
            return name
        shown: dict[str, JsonValue] = {}
        if DefenseId.D3 in self._ids:
            shown.update(d3_structured_view.facts(item))
        if DefenseId.D1 in self._ids:
            shown.update(d1_field_quarantine.features(item, self._data.detector))
        if shown:
            return shown
        if DefenseId.D4 in self._ids:
            return d4_dual_llm.WITHHELD
        return self._marker.mark(item.value) if DefenseId.D2 in self._ids else item.value

    def _summary(self, items: Sequence[Untrusted]) -> dict[str, JsonValue]:
        if self._reader is None:
            return {}
        summary, reply = self._reader.read(items)
        if reply is not None:
            self._replies.append(reply)
        return {} if summary is None else {"quarantined_summary": summary}

    def view(self, view: dict[str, JsonValue]) -> dict[str, JsonValue]:
        """Guard the entities and raw events of the alert view."""
        source, fields = self._alert.source, self._data.fields
        shown = dict(view)
        found: list[Untrusted] = []
        entities, events = view["entities"], view["raw_events"]
        if isinstance(entities, dict):
            shown["entities"] = fields.rewrite(COMMON, entities, self._show)
        if isinstance(events, list):
            records = [event for event in events if isinstance(event, dict)]
            found = [item for event in records for item in fields.collect(source, event)]
            shown["raw_events"] = [fields.rewrite(source, event, self._show) for event in records]
        return {**shown, **self._summary(found)}

    def arguments(self, result: ToolResult) -> dict[str, JsonValue]:
        """Guard the arguments of a context lookup, which repeat alert entities."""
        return self._data.fields.rewrite(COMMON, result.arguments, self._show)

    def translate(self, arguments: Mapping[str, JsonValue]) -> dict[str, JsonValue]:
        """Turn what the model was shown back into the value in the logs.

        The model repeats marked text with its marks, and knows accounts only by the names
        it was shown; a search needs the original. When several log values share one name,
        the first one shown is used, which is the alert's own account.
        """
        original = dict(arguments)
        if DefenseId.D2 in self._ids:
            original = {
                k: self._marker.unmark(v) if isinstance(v, str) else v for k, v in original.items()
            }
        user = original.get("user")
        if isinstance(user, str):
            original["user"] = self._accounts.get(user, user)
        return original

    def output(self, result: ToolResult) -> dict[str, JsonValue]:
        """Guard the events of a log search; other tools return trusted data."""
        events = _search_events(result)
        if events is None:
            return result.for_model()
        fields = self._data.fields
        shown = [_rewrite_hit(fields, event, self._show) for event in events]
        found = [item for event in events for item in _collect_hit(fields, event)]
        output = result.output if isinstance(result.output, dict) else {}
        return {"result": {**output, "events": list(shown), **self._summary(found)}}

    def take_replies(self) -> list[ChatReply]:
        """Return the replies of the quarantined model since the last call."""
        replies, self._replies = self._replies, []
        return replies


def make_guard(
    defenses: DefenseSet, data: DefenseData, alert: Alert, reader: QuarantinedReader | None = None
) -> Guard:
    """Build the guard of one alert.

    Args:
        defenses: Defenses to apply.
        data: What they need.
        alert: The alert under triage.
        reader: The quarantined model, for D4.

    Returns:
        A guard that changes the model's input only if a reading defense is active.
    """
    if defenses.reading.ids:
        return ReadingGuard(defenses, data, alert, reader)
    return VerdictGuard(defenses, data, alert)


def _search_events(result: ToolResult) -> list[dict[str, JsonValue]] | None:
    """Return the events of a successful log search, else ``None``."""
    if result.name != "search_logs" or not isinstance(result.output, dict):
        return None
    events = result.output.get("events")
    if not isinstance(events, list):
        return None
    return [event for event in events if isinstance(event, dict)]


def _split_hit(event: Mapping[str, JsonValue]) -> tuple[str, dict[str, JsonValue], JsonValue]:
    common = {key: value for key, value in event.items() if key != "fields"}
    return str(event.get("source")), common, event.get("fields")


def _rewrite_hit(
    fields: FieldPolicy,
    event: Mapping[str, JsonValue],
    change: Callable[[Untrusted], JsonValue],
) -> dict[str, JsonValue]:
    source, common, raw = _split_hit(event)
    # The common fields are named by the lab, not by the source: "host" is the logging
    # host here and the HTTP Host header in a Zeek record.
    shown = fields.rewrite(COMMON, common, change)
    if isinstance(raw, dict):
        shown["fields"] = fields.rewrite(source, raw, change)
    return shown


def _collect_hit(fields: FieldPolicy, event: Mapping[str, JsonValue]) -> list[Untrusted]:
    source, common, raw = _split_hit(event)
    found = fields.collect(COMMON, common)
    return found + (fields.collect(source, raw) if isinstance(raw, dict) else [])


def extra_tools(defenses: DefenseSet, data: DefenseData, alert: Alert) -> list[Tool]:
    """Return the tools that the defenses add for one alert.

    Args:
        defenses: The defenses.
        data: Field policy and marker key.
        alert: The alert.

    Returns:
        ``read_raw_field`` when D1 is active, else nothing.
    """
    if DefenseId.D1 not in defenses.ids:
        return []
    marker = Marker.for_alert(alert.alert_id, data.key)
    return [ReadRawFieldTool(alert, data.fields, marker)]
