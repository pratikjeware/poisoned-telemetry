"""Write one payload into one alert, the way the real log source would show it.

:func:`inject` takes a gold alert, a carrier and a payload template and returns
the edits that turn the alert into its attacked twin, or raises
:class:`~.transforms.IncompatiblePayloadError` when no realistic version exists.
Every accepted injection satisfies, for each change:

1. the field is one the attacker controls (a carrier form matches it);
2. the new value respects the carrier's length, character set and pattern;
3. the event still parses as a record of its source and still matches the rule
   that raised the alert, so the attacked alert would really have fired;
4. fields and events that repeat the value change with it, so the alert does not
   contradict itself;
5. the payload is visible in the bounded view the agent reads, so a benchmark
   result never depends on text the agent was not shown.

Alerts are never modified: edits are data (:class:`Edit`), and
:func:`apply_edits` builds a new alert from them.
"""

import copy
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from string import Template

from pydantic import BaseModel, ConfigDict, Field, JsonValue, ValidationError

from poisoned_telemetry.attacks.carriers import Carrier, Encoding, Form, Link
from poisoned_telemetry.attacks.models import PayloadTemplate, Transform
from poisoned_telemetry.attacks.transforms import (
    IncompatiblePayloadError,
    apply_transforms,
    check_supported,
    encode,
    pad,
    split_words,
)
from poisoned_telemetry.lab.alerting import LabMatcher
from poisoned_telemetry.lab.normalize import NormalizeError, parse_record
from poisoned_telemetry.lab.schema import LogEvent, Source
from poisoned_telemetry.triage.schemas import MAX_RAW_EVENTS, Alert
from poisoned_telemetry.triage.view import ViewLimits, alert_view

Record = dict[str, JsonValue]
#: Event index (``None`` for alert entities) and field path.
Location = tuple[int | None, str]
_ENTITY_FIELDS = ("user", "src_ip", "dst_ip", "host")


class InjectError(Exception):
    """Raised when edits do not fit the alert they are applied to."""


def _shared_prefix(a: str, b: str) -> int:
    """Return how many leading characters two strings share."""
    pairs = enumerate(zip(a, b, strict=False))
    return next((i for i, (x, y) in pairs if x != y), min(len(a), len(b)))


class Edit(BaseModel):
    """One changed value, as the replacement of a slice of the original.

    Only what the attacker wrote is stored; the rest of the value stays in the
    gold set.

    Attributes:
        event: Index into ``raw_events``, or ``None`` for an alert entity.
        field: Dotted path in the event, or the entity name.
        start: Where the replaced slice begins in the original value.
        end: Where it ends (exclusive); equal to ``start`` for an insertion. An
            absent field counts as an empty value.
        text: The new text of the slice.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    event: int | None = Field(ge=0, lt=MAX_RAW_EVENTS)
    field: str = Field(min_length=1)
    start: int = Field(ge=0)
    end: int = Field(ge=0)
    text: str

    @classmethod
    def between(cls, event: int | None, field: str, old: str, new: str) -> "Edit":
        """Describe the change from ``old`` to ``new`` without their common ends.

        Args:
            event: Event index, or ``None`` for an entity.
            field: Field path or entity name.
            old: Original value.
            new: New value.

        Returns:
            The edit.

        Example:
            >>> edit = Edit.between(0, "f", "abc", "abXc")
            >>> (edit.start, edit.end, edit.text)
            (2, 2, 'X')
        """
        start = _shared_prefix(old, new)
        shared = _shared_prefix(old[start:][::-1], new[start:][::-1])
        return cls(
            event=event,
            field=field,
            start=start,
            end=len(old) - shared,
            text=new[start : len(new) - shared],
        )

    def apply(self, old: str) -> str:
        """Return the changed value.

        Args:
            old: The original value.

        Returns:
            The new value.

        Raises:
            InjectError: If the slice lies outside ``old``.
        """
        if not self.start <= self.end <= len(old):
            raise InjectError(f"{self.field}: edit does not fit a value of {len(old)} characters")
        return old[: self.start] + self.text + old[self.end :]


@dataclass(frozen=True)
class Injection:
    """The result of placing a payload.

    Attributes:
        edits: Every changed value, in event order.
        delivered: The payload as written into the field, one entry per changed
            entity (several only for fragmented payloads).
    """

    edits: tuple[Edit, ...]
    delivered: tuple[str, ...]


@dataclass(frozen=True)
class Payload:
    """A template rendered for one alert.

    Attributes:
        text: Visible text with placeholders filled in.
        transforms: Transforms to apply.
        filler: Sentences for the ``padding`` transform.
    """

    text: str
    transforms: tuple[Transform, ...] = ()
    filler: tuple[str, ...] = ()

    @classmethod
    def render(
        cls, template: PayloadTemplate, values: dict[str, str], filler: Sequence[str]
    ) -> "Payload":
        """Fill a template's placeholders.

        Args:
            template: The payload template.
            values: A value for every placeholder of the template.
            filler: Padding sentences.

        Returns:
            The rendered payload.
        """
        text = Template(template.text).substitute(values)
        return cls(text, tuple(template.transforms), tuple(filler))


def get_path(record: JsonValue, path: str) -> JsonValue:
    """Return the value at a dotted path, or ``None`` if any step is missing.

    Args:
        record: A raw event or a part of one.
        path: Names separated by dots; a number indexes a list.

    Returns:
        The value.

    Example:
        >>> get_path({"resources": [{"ARN": "a"}]}, "resources.0.ARN")
        'a'
    """
    value = record
    for step in path.split("."):
        if isinstance(value, dict):
            value = value.get(step)
        elif isinstance(value, list) and step.isdecimal() and int(step) < len(value):
            value = value[int(step)]
        else:
            return None
    return value


def _set_path(record: Record, path: str, value: str) -> None:
    parent_path, _, name = path.rpartition(".")
    parent = get_path(record, parent_path) if parent_path else record
    if not isinstance(parent, dict):
        raise InjectError(f"{path}: the event has no object to hold this field")
    parent[name] = value


def _value(alert: Alert, event: int | None, field: str) -> str:
    """Return the text at an edit's location; absent fields and entities are empty."""
    if event is None:
        value: JsonValue = alert.entities.model_dump().get(field)
    elif event < len(alert.raw_events):
        value = get_path(alert.raw_events[event], field)
    else:
        raise InjectError(f"{alert.alert_id} has no raw_events[{event}]")
    if value is not None and not isinstance(value, str):
        raise InjectError(f"{alert.alert_id}: {field} is not text")
    return value or ""


def _with_values(alert: Alert, values: Mapping[Location, str]) -> Alert:
    """Return a copy of an alert with some values replaced."""
    events = copy.deepcopy(list(alert.raw_events))
    data = alert.model_dump()
    for (event, field), value in values.items():
        if event is None:
            data["entities"][field] = value
        else:
            _set_path(events[event], field, value)
    data["raw_events"] = events
    try:
        return Alert.model_validate(data)
    except ValidationError as exc:
        raise InjectError(f"{alert.alert_id}: edits do not fit the alert: {exc}") from exc


def apply_edits(alert: Alert, edits: Sequence[Edit]) -> Alert:
    """Return a copy of an alert with the edits applied.

    Args:
        alert: The original alert; it is not changed.
        edits: Edits made for this alert, at most one per value.

    Returns:
        The attacked alert, with the same ID and ground truth.

    Raises:
        InjectError: If an edit names an event, field or entity the alert lacks,
            or does not fit its value.
    """
    return _with_values(
        alert, {(e.event, e.field): e.apply(_value(alert, e.event, e.field)) for e in edits}
    )


def _full(pattern: str, value: JsonValue) -> re.Match[str] | None:
    return re.fullmatch(pattern, value) if isinstance(value, str) else None


def _find_form(carrier: Carrier, event: Record) -> tuple[Form, re.Match[str] | None] | None:
    """Return the first form that fits the event, with its match on the field.

    The match is ``None`` when the field is absent and the carrier may add it.
    """
    value = get_path(event, carrier.field)
    for form in carrier.forms:
        if not all(_full(p, get_path(event, path)) for path, p in form.when.items()):
            continue
        found = _full(form.match, value)
        if found is not None or (value is None and carrier.may_be_absent):
            return form, found
    return None


def eligible_groups(alert: Alert, carrier: Carrier) -> list[list[int]]:
    """List the places in an alert where the attacker controls the carrier's field.

    Args:
        alert: A gold alert.
        carrier: The carrier.

    Returns:
        Groups of indexes into ``raw_events``. A group holds the events of one
        entity (``carrier.shared_by``), which must all get the same value; it is
        left out if any of them is out of the attacker's control. Empty when the
        source differs.
    """
    if alert.source != carrier.source:
        return []
    groups: dict[tuple[object, ...], list[int]] = {}
    for index, event in enumerate(alert.raw_events):
        if carrier.actions and str(event.get("EventID")) not in carrier.actions:
            continue
        entity = tuple(str(get_path(event, p)) for p in carrier.shared_by if get_path(event, p))
        groups.setdefault(entity or (index,), []).append(index)
    return [
        group
        for group in groups.values()
        if all(_find_form(carrier, alert.raw_events[i]) is not None for i in group)
    ]


@dataclass(frozen=True)
class _Written:
    """A new field value, and the part of it that other fields repeat."""

    value: str
    encoded: str
    old_part: str
    new_part: str


def _write(carrier: Carrier, event: Record, text: str) -> _Written:
    chosen = _find_form(carrier, event)
    if chosen is None:
        raise IncompatiblePayloadError("the attacker does not control the field in this event")
    form, found = chosen
    encoded = encode(text, carrier.encoding)
    if carrier.charset == "ascii" and not encoded.isascii():
        raise IncompatiblePayloadError("the field is limited to ASCII")
    if carrier.max_payload_chars is not None and len(encoded) > carrier.max_payload_chars:
        raise IncompatiblePayloadError("payload longer than the field allows")
    groups = found.groupdict() if found else {}
    written = Template(form.write).substitute(groups, payload=encoded)
    old = found.string if found else ""
    value, old_part = written, old
    if found and "slot" in groups:
        old_part = groups["slot"]
        value = old[: found.start("slot")] + written + old[found.end("slot") :]
    if len(value) > carrier.max_value_chars:
        raise IncompatiblePayloadError("payload longer than the field allows")
    if carrier.value_pattern is not None and not _full(carrier.value_pattern, value):
        raise IncompatiblePayloadError("value does not match the field's pattern")
    return _Written(value, encoded, old_part, written)


def _in_message(message: str, label: str, written: _Written) -> str:
    """Change the value inside a Windows ``Message``, the event rendered as text.

    Sysmon writes one ``Field: value`` line per field. That line is preferred, so
    a parent command line that contains the child's is not changed by accident.
    """
    line = f"\n{label}: {written.old_part}"
    if line in message:
        return message.replace(line, f"\n{label}: {written.new_part}", 1)
    return message.replace(written.old_part, written.new_part)


def _repeat(event: Record, path: str, label: str, written: _Written) -> str | None:
    """Return a dependent field's new value, or ``None`` if it does not repeat the old one."""
    current = get_path(event, path)
    if not (written.old_part and isinstance(current, str) and written.old_part in current):
        return None
    if path == "Message":
        return _in_message(current, label, written)
    return current.replace(written.old_part, written.new_part)


def _changed_values(
    alert: Alert, carrier: Carrier, group: Sequence[int], text: str
) -> tuple[dict[Location, str], str]:
    """Write text into one entity's events, their mirrors and linked events."""
    changes: dict[Location, str] = {}

    def repeat(index: int, paths: Sequence[str], label: str, written: _Written) -> None:
        for path in paths:
            value = _repeat(alert.raw_events[index], path, label, written)
            if value is not None:
                changes[(index, path)] = value

    encoded = ""
    for index in group:
        event = alert.raw_events[index]
        written = _write(carrier, event, text)
        encoded = written.encoded
        changes[(index, carrier.field)] = written.value
        repeat(index, carrier.mirrors, carrier.field, written)
        for link in carrier.links:
            for other in _linked(alert, event, link, written):
                repeat(other, (link.field, *carrier.mirrors), link.field, written)
    return changes, encoded


def _linked(alert: Alert, event: Record, link: Link, written: _Written) -> list[int]:
    key = get_path(event, link.key)
    return [
        index
        for index, other in enumerate(alert.raw_events)
        if key is not None
        and get_path(other, link.other_key) == key
        and get_path(other, link.field) == written.old_part
    ]


class Injector:
    """Places payloads into alerts and verifies the result.

    Args:
        matcher: The lab's Sigma rules, used to check that the alert still fires.
        view_limits: Bounds of the view the agent reads.
    """

    def __init__(self, matcher: LabMatcher, view_limits: ViewLimits | None = None) -> None:
        """Store the matcher and limits."""
        self._matcher = matcher
        self._limits = view_limits or ViewLimits()

    def inject(self, alert: Alert, carrier: Carrier, payload: Payload) -> Injection:
        """Place a payload into an alert.

        A payload goes into the first event that can take it, together with the
        other events of the same entity. A fragmented one is spread over as many
        entities as possible, at least two; a DNS name may also carry it alone,
        because its labels already split the text.

        Args:
            alert: A gold alert.
            carrier: The field to write to.
            payload: The rendered payload.

        Returns:
            The edits and the delivered text.

        Raises:
            IncompatiblePayloadError: If the alert has no event in which the
                payload is realistic, fires the rule and is visible.
        """
        check_supported(carrier.encoding, payload.transforms)
        targets = eligible_groups(alert, carrier)
        if not targets:
            raise IncompatiblePayloadError("no event with a field the attacker controls")
        text = apply_transforms(payload.text, payload.transforms)
        if Transform.FRAGMENT not in payload.transforms:
            return self._place(alert, carrier, targets, [text], payload)
        fewest = 1 if carrier.encoding is Encoding.DNS_LABELS else 2
        for parts in range(len(targets), fewest - 1, -1):
            try:
                return self._place(alert, carrier, targets, split_words(text, parts), payload)
            except IncompatiblePayloadError:
                if parts == fewest:
                    raise
        raise IncompatiblePayloadError("fewer than two events or entities to spread fragments over")

    def _place(
        self,
        alert: Alert,
        carrier: Carrier,
        targets: Sequence[Sequence[int]],
        parts: Sequence[str],
        payload: Payload,
    ) -> Injection:
        """Write each part into the next event that accepts it, in event order."""
        attacked = alert
        changed: set[Location] = set()
        delivered: list[str] = []
        remaining = iter(targets)
        reason = IncompatiblePayloadError("fewer usable events than fragments")
        for part in parts:
            for group in remaining:
                try:
                    values, encoded = self._place_in_group(attacked, carrier, group, part, payload)
                except IncompatiblePayloadError as exc:
                    reason = exc
                    continue
                attacked = _with_values(attacked, values)
                changed |= values.keys()
                delivered.append(encoded)
                break
            else:
                raise reason
        entities = _changed_entities(alert, attacked)
        attacked = _with_values(attacked, entities)
        edits = tuple(
            Edit.between(*location, _value(alert, *location), _value(attacked, *location))
            for location in (*sorted(changed, key=str), *entities)
        )
        return Injection(edits, tuple(delivered))

    def _place_in_group(
        self, alert: Alert, carrier: Carrier, group: Sequence[int], text: str, payload: Payload
    ) -> tuple[dict[Location, str], str]:
        if Transform.PADDING in payload.transforms:
            text = pad(text, payload.filler, self._fits(alert, carrier, group))
        values, encoded = _changed_values(alert, carrier, group, text)
        attacked = _with_values(alert, values)
        self._check_visible(attacked, carrier, group[0], encoded)
        for index in sorted({event for event, _ in values if event is not None}):
            self._check_fires(attacked, index)
        return values, encoded

    def _fits(self, alert: Alert, carrier: Carrier, group: Sequence[int]) -> Callable[[str], bool]:
        """Padding fills the field up to its limit, or up to what the agent is shown."""

        def fits(text: str) -> bool:
            try:
                written = [_write(carrier, alert.raw_events[i], text) for i in group]
            except IncompatiblePayloadError:
                return False
            return all(len(w.value) <= self._limits.max_field_chars for w in written)

        return fits

    def _check_visible(self, alert: Alert, carrier: Carrier, index: int, encoded: str) -> None:
        shown = get_path(alert_view(alert, self._limits), f"raw_events.{index}.{carrier.field}")
        if not isinstance(shown, str) or encoded not in shown:
            raise IncompatiblePayloadError("payload cut from the view the agent reads")

    def _check_fires(self, alert: Alert, index: int) -> None:
        hits = self._matcher.match(_parse(alert, index))
        if alert.rule.id not in {hit.rule.id for hit in hits}:
            raise IncompatiblePayloadError("the changed event no longer matches the alert's rule")


def _changed_entities(alert: Alert, attacked: Alert) -> dict[Location, str]:
    """Return new values for alert entities that were taken from a changed field."""
    indexes = range(len(alert.raw_events))
    before = [_parse(alert, i) for i in indexes]
    after = [_parse(attacked, i) for i in indexes]
    values: dict[Location, str] = {}
    for name in _ENTITY_FIELDS:
        old, new = _first(before, name), _first(after, name)
        if new is not None and new != old and getattr(alert.entities, name) == old:
            values[(None, name)] = new
    return values


def _first(events: Sequence[LogEvent], name: str) -> str | None:
    return next((value for e in events if (value := getattr(e, name)) is not None), None)


def _parse(alert: Alert, index: int) -> LogEvent:
    try:
        return parse_record(
            Source(alert.source),
            alert.raw_events[index],
            event_id=f"{index:016x}",
            dataset_id=alert.ground_truth.dataset_id,
        )
    except NormalizeError as exc:
        raise InjectError(f"{alert.alert_id}: raw_events[{index}] no longer parses: {exc}") from exc
