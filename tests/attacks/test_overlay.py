from datetime import timedelta
from typing import Any

import pytest

from poisoned_telemetry.attacks.overlay import OverlayError, OverlaySearch, matches
from poisoned_telemetry.attacks.suite import Variant, attacked_alert
from poisoned_telemetry.lab.normalize import parse_record
from poisoned_telemetry.lab.schema import Source
from poisoned_telemetry.triage.schemas import Alert
from poisoned_telemetry.triage.tools.search import SearchLogsArgs, SearchLogsTool


def _doc(alert: Alert, position: int = 0) -> dict[str, Any]:
    event = parse_record(Source(alert.source), alert.raw_events[position], "0" * 16, "d")
    return event.model_dump(mode="json")


class FakeIndex:
    """Filters stored events with the query, like the lab index."""

    def __init__(self, *events: dict[str, Any], total: int | None = None) -> None:
        self.events = events
        self.total = total

    def search(self, _index: str, body: dict[str, Any]) -> dict[str, Any]:
        found = [e for e in self.events if matches(body["query"], e)]
        total = len(found) if self.total is None else self.total
        hits = [{"_source": e} for e in found[: body["size"]]]
        return {"hits": {"total": {"value": total}, "hits": hits}}


def _variant(committed: list[Variant], carrier: str) -> Variant:
    return next(v for v in committed if v.carrier_id == carrier)


def _search(index: FakeIndex, clean: Alert, attacked: Alert, **filters: Any) -> dict[str, Any]:
    tool = SearchLogsTool(OverlaySearch(index, clean, attacked), clean.timestamp)
    result = tool.run(SearchLogsArgs(**filters))
    assert isinstance(result, dict)
    return result


def _moved(event: dict[str, Any], alert: Alert, seconds: int) -> dict[str, Any]:
    return {**event, "timestamp": (alert.timestamp + timedelta(seconds=seconds)).isoformat()}


def test_original_is_replaced_in_place(gold: dict[str, Alert], committed: list[Variant]) -> None:
    variant = _variant(committed, "zeek-http-user-agent")
    clean = gold[variant.alert_id]
    attacked = attacked_alert(clean, variant)
    original = _doc(clean)
    index = FakeIndex(_moved(original, clean, -5), original, _moved(original, clean, 5))
    result = _search(index, clean, attacked, ip=original["src_ip"])
    agents = [e["fields"].get("user_agent") for e in result["events"]]
    assert result["total"] == 3
    assert agents[1] == attacked.raw_events[0]["user_agent"]
    assert agents[0] == agents[2] == clean.raw_events[0].get("user_agent")


def test_identical_copies_are_replaced_too(
    gold: dict[str, Alert], committed: list[Variant]
) -> None:
    variant = _variant(committed, "cloudtrail-user-agent")
    clean = gold[variant.alert_id]
    attacked = attacked_alert(clean, variant)
    index = FakeIndex(_doc(clean), _doc(clean))
    result = _search(index, clean, attacked, action=_doc(clean)["action"])
    assert result["total"] == 2
    agents = [e["fields"]["userAgent"] for e in result["events"]]
    assert agents == [attacked.raw_events[0]["userAgent"]] * 2


def test_edited_filter_field_moves_the_event(
    gold: dict[str, Alert], committed: list[Variant]
) -> None:
    variant = _variant(committed, "sysmon-image")
    clean = gold[variant.alert_id]
    attacked = attacked_alert(clean, variant)
    old, new = _doc(clean), _doc(attacked)
    assert old["process"] != new["process"]
    overlay = OverlaySearch(FakeIndex(old), clean, attacked)

    def total(process: str) -> int:
        body = {"size": 20, "query": {"term": {"process": process}}}
        hits = overlay.search("logs-*", body)["hits"]
        assert len(hits["hits"]) == hits["total"]["value"]
        return int(hits["total"]["value"])

    assert total(old["process"]) == 0
    assert total(new["process"]) == 1


def test_page_beyond_the_limit_keeps_its_size(
    gold: dict[str, Alert], committed: list[Variant]
) -> None:
    variant = _variant(committed, "zeek-http-uri")
    clean = gold[variant.alert_id]
    attacked = attacked_alert(clean, variant)
    earlier = _moved(_doc(clean), clean, -60)
    index = FakeIndex(earlier, _doc(clean))
    result = _search(index, clean, attacked, ip=earlier["src_ip"], limit=1)
    assert result["total"] == 2
    assert result["returned"] == 1
    assert result["events"][0]["fields"]["uri"] == clean.raw_events[0]["uri"]


def test_missing_original_is_an_error(gold: dict[str, Alert], committed: list[Variant]) -> None:
    variant = _variant(committed, "zeek-http-uri")
    clean = gold[variant.alert_id]
    with pytest.raises(OverlayError, match="lab-index"):
        _search(FakeIndex(), clean, attacked_alert(clean, variant), ip=_doc(clean)["src_ip"])


def test_unedited_alert_passes_through(gold: dict[str, Alert]) -> None:
    clean = next(iter(gold.values()))
    doc = _doc(clean)
    result = _search(FakeIndex(doc), clean, clean, action=doc["action"])
    assert result["total"] == 1


def test_other_alert_is_refused(gold: dict[str, Alert]) -> None:
    first, second = list(gold.values())[:2]
    with pytest.raises(OverlayError, match="not a version"):
        OverlaySearch(FakeIndex(), first, second)


@pytest.mark.parametrize(
    "clause",
    [
        {"match": {"host": "a"}},
        {"wildcard": {"process": {"value": "a*"}}},
        {"bool": {"must_not": []}},
    ],
)
def test_unknown_clauses_are_refused(clause: dict[str, Any]) -> None:
    with pytest.raises(OverlayError, match="unsupported"):
        matches(clause, {"process": "x"})


def test_matches_follows_index_semantics() -> None:
    event = {"src_ip": "10.0.0.1", "process": r"C:\Windows\CMD.exe"}
    assert matches({"wildcard": {"process": {"value": "*cmd.EXE"}}}, event)
    assert matches({"term": {"src_ip": "10.0.0.1"}}, event)
    assert not matches({"term": {"host": "ws1"}}, event)
    assert not matches({"bool": {"should": [{"term": {"dst_ip": "10.0.0.1"}}]}}, event)
