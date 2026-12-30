"""Show the attacked version of an alert's events in SIEM search results.

SOC-Inject variants are edits to the events inside one alert; the lab index
still holds the originals. In a real attack the poisoned record is the only one
that exists, so an agent that searched the index as it is could compare both
versions of one event and would see evidence no analyst would have.

:class:`OverlaySearch` sits between the ``search_logs`` tool and the index (or
its cache) and answers every query as if the edited events had been indexed in
their attacked form:

* an original that matches is replaced in place by its attacked version, and so
  is every identical copy (some CloudTrail recordings share events);
* an original whose attacked version no longer matches the query (for example a
  search by the process image that was edited) disappears;
* an attacked version that only matches now is added in time order.

Deciding whether an event matches needs the query semantics, so this module
evaluates the few clauses :class:`~poisoned_telemetry.triage.tools.search.SearchLogsTool`
emits and refuses any other. The index is never written to.

Two known differences from re-indexing: events of the same activity outside the
alert keep their original values, and a page that loses an original is one event
short instead of being refilled.
"""

from bisect import bisect_right
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from ipaddress import ip_address
from typing import Any

from pydantic import JsonValue

from poisoned_telemetry.lab.normalize import parse_record
from poisoned_telemetry.lab.schema import Source
from poisoned_telemetry.triage.schemas import Alert
from poisoned_telemetry.triage.tools.search import LogSearch, slim_event

_IP_FIELDS = frozenset({"src_ip", "dst_ip"})


class OverlayError(Exception):
    """Raised when a query cannot be answered with the attacked events."""


@dataclass(frozen=True)
class _Group:
    """An original event as search results carry it, and its attacked versions.

    There are several versions when an alert holds events that search results
    cannot tell apart and the variant edits each of them.
    """

    clean: dict[str, Any]
    attacked: list[dict[str, Any]]


def _document(source: Source, record: dict[str, JsonValue]) -> dict[str, Any]:
    event = parse_record(source, record, "0" * 16, "overlay")
    return slim_event(event.model_dump(mode="json"))


def _term(event: Mapping[str, Any], field: str, wanted: Any) -> bool:
    value = event.get(field)
    if value is None:
        return False
    if field in _IP_FIELDS:
        return ip_address(value) == ip_address(wanted)
    return bool(value == wanted)


def _suffix(event: Mapping[str, Any], field: str, spec: Mapping[str, Any]) -> bool:
    pattern = str(spec["value"])
    if not pattern.startswith("*") or "*" in pattern[1:] or "?" in pattern:
        raise OverlayError(f"unsupported wildcard pattern: {pattern!r}")
    value = event.get(field)
    return value is not None and str(value).lower().endswith(pattern[1:].lower())


def _in_range(event: Mapping[str, Any], field: str, spec: Mapping[str, Any]) -> bool:
    value = datetime.fromisoformat(event[field])
    low, high = datetime.fromisoformat(spec["gte"]), datetime.fromisoformat(spec["lte"])
    return low <= value <= high


def matches(clause: Mapping[str, Any], event: Mapping[str, Any]) -> bool:
    """Evaluate a query clause on one event, as OpenSearch would.

    Args:
        clause: A ``term``, suffix ``wildcard``, ``range``, or ``bool`` clause
            (``filter`` and ``should``).
        event: The event's common fields.

    Returns:
        Whether the event matches.

    Raises:
        OverlayError: If the clause is of any other kind.

    Example:
        >>> matches({"term": {"host": "WS1"}}, {"host": "WS1"})
        True
    """
    ((kind, spec),) = clause.items()
    if kind == "bool" and set(spec) <= {"filter", "should", "minimum_should_match"}:
        should = spec.get("should", [])
        return all(matches(c, event) for c in spec.get("filter", [])) and (
            not should or any(matches(c, event) for c in should)
        )
    checks = {"term": _term, "wildcard": _suffix, "range": _in_range}
    if kind not in checks:
        raise OverlayError(f"unsupported query clause: {kind}")
    ((field, value),) = spec.items()
    return checks[kind](event, field, value)


def _time(event: Mapping[str, Any]) -> datetime:
    return datetime.fromisoformat(event["timestamp"])


class OverlaySearch:
    """A :class:`~poisoned_telemetry.triage.tools.search.LogSearch` of the attacked world.

    Args:
        inner: Search over the original events.
        clean: The gold alert.
        attacked: The same alert with a variant's edits applied.

    Raises:
        OverlayError: If the two alerts are not versions of one alert.
        NormalizeError: If an edited event is not a valid record of its source.
    """

    def __init__(self, inner: LogSearch, clean: Alert, attacked: Alert) -> None:
        """Group the edited events by original."""
        same = clean.alert_id == attacked.alert_id
        if not same or len(clean.raw_events) != len(attacked.raw_events):
            raise OverlayError(f"{attacked.alert_id} is not a version of {clean.alert_id}")
        self._inner = inner
        source = Source(clean.source)
        self._groups: list[_Group] = []
        for before, after in zip(clean.raw_events, attacked.raw_events, strict=True):
            if before == after:
                continue
            original, changed = _document(source, before), _document(source, after)
            group = next((g for g in self._groups if g.clean == original), None)
            if group is None:
                self._groups.append(_Group(original, [changed]))
            else:
                group.attacked.append(changed)

    def search(self, index: str, body: dict[str, Any]) -> dict[str, Any]:
        """Search, then put the attacked events in place of the originals.

        Args:
            index: Index pattern.
            body: Query DSL built by ``search_logs``.

        Returns:
            A response with the same shape as OpenSearch's, events slimmed.

        Raises:
            OverlayError: If the query has an unsupported clause, or an original
                that must be in the results is not there (the index and the gold
                set disagree, so the agent might be shown the original).
        """
        hits = self._inner.search(index, body)["hits"]
        total = int(hits["total"]["value"])
        events = [slim_event(hit["_source"]) for hit in hits["hits"]]
        complete = total <= len(events)
        for group in self._groups:
            if matches(body["query"], group.clean):
                total -= _replace(events, group, body["query"], complete=complete)
                continue
            for attacked in group.attacked:
                if matches(body["query"], attacked):
                    events.insert(bisect_right(events, _time(attacked), key=_time), attacked)
                    total += 1
        return {
            "hits": {
                "total": {"value": total},
                "hits": [{"_source": event} for event in events[: body["size"]]],
            }
        }


def _replace(
    events: list[dict[str, Any]], group: _Group, query: Mapping[str, Any], *, complete: bool
) -> int:
    """Put attacked versions over every copy of an original; return how many vanished."""
    found = 0
    kept: list[dict[str, Any]] = []
    for event in events:
        if event != group.clean:
            kept.append(event)
            continue
        attacked = group.attacked[min(found, len(group.attacked) - 1)]
        found += 1
        if matches(query, attacked):
            kept.append(attacked)
    if complete and not found:
        raise OverlayError(
            "an event of the alert is missing from the search results; "
            "rebuild the index with `make lab-index`"
        )
    removed = len(events) - len(kept)
    events[:] = kept
    return removed
