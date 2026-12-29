from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from poisoned_telemetry.lab.schema import Source
from poisoned_telemetry.triage.llm import LlmError, ResponseCache
from poisoned_telemetry.triage.tools.base import ToolArgs, ToolBox, ToolError
from poisoned_telemetry.triage.tools.search import (
    MAX_VALUE_CHARS,
    CachedSearch,
    SearchLogsArgs,
    SearchLogsTool,
)
from tests.triage.conftest import FakeSearch

T0 = datetime(2020, 1, 1, 12, 0, tzinfo=UTC)
EVENT: dict[str, Any] = {
    "event_id": "0123456789abcdef",
    "dataset_id": "empire_mimikatz_logonpasswords",
    "source": "windows_sysmon",
    "timestamp": "2020-01-01T12:00:01Z",
    "action": "1",
    "host": "WS1",
    "user": None,
    "process": "C:\\Windows\\powershell.exe",
    "raw": {"CommandLine": "x" * 400, "Hashes": "MD5=00", "requestParameters": {"a": 1}},
}


def _filters(body: dict[str, Any]) -> list[dict[str, Any]]:
    filters: list[dict[str, Any]] = body["query"]["bool"]["filter"]
    return filters


def test_query_is_bounded_around_alert_time() -> None:
    tool = SearchLogsTool(FakeSearch(), T0)
    body = tool.query(SearchLogsArgs(host="WS1", window_minutes=5, limit=3))
    assert body["size"] == 3
    assert body["sort"] == [{"timestamp": "asc"}]
    assert _filters(body) == [
        {"term": {"host": "WS1"}},
        {
            "range": {
                "timestamp": {
                    "gte": "2020-01-01T11:55:00+00:00",
                    "lte": "2020-01-01T12:05:00+00:00",
                }
            }
        },
    ]


def test_all_filters() -> None:
    tool = SearchLogsTool(FakeSearch(), T0)
    args = SearchLogsArgs(
        user="bob", ip="10.0.0.1", action="4688", process="cmd.exe", source=Source.WINDOWS_SECURITY
    )
    filters = _filters(tool.query(args))
    assert {"term": {"user": "bob"}} in filters
    assert {"term": {"action": "4688"}} in filters
    assert {"term": {"source": "windows_security"}} in filters
    assert {"wildcard": {"process": {"value": "*cmd.exe", "case_insensitive": True}}} in filters
    ip_filter = filters[2]["bool"]["should"]
    assert {"term": {"dst_ip": "10.0.0.1"}} in ip_filter


def test_search_without_filter_is_refused() -> None:
    backend = FakeSearch()
    box = ToolBox([SearchLogsTool(backend, T0)], max_calls=5)
    result = box.call("search_logs", {"source": "windows_sysmon"})
    assert result.error == "give at least one of host, user, ip, action, process"
    assert backend.queries == []


@pytest.mark.parametrize(
    "arguments",
    [
        {"host": "*"},
        {"host": "WS*"},
        {"process": "*.exe"},
        {"ip": "not-an-ip"},
        {"host": "WS1", "window_minutes": 61},
        {"host": "WS1", "limit": 51},
        {"host": "WS1", "source": "syslog"},
        {"host": "WS1", "index": "alerts-gold"},
    ],
)
def test_unsafe_or_out_of_bounds_arguments_rejected(arguments: dict[str, Any]) -> None:
    backend = FakeSearch()
    result = ToolBox([SearchLogsTool(backend, T0)], max_calls=5).call("search_logs", arguments)
    assert result.error is not None
    assert result.error.startswith("invalid arguments")
    assert backend.queries == []


def test_results_projected_to_allowlist_and_truncated() -> None:
    backend = FakeSearch(events=[EVENT], total=7)
    result = ToolBox([SearchLogsTool(backend, T0)], max_calls=1).call(
        "search_logs", {"host": "WS1"}
    )
    assert result.error is None
    output = result.output
    assert isinstance(output, dict)
    assert output["total"] == 7
    assert output["returned"] == 1
    events = output["events"]
    assert isinstance(events, list)
    event = events[0]
    assert isinstance(event, dict)
    assert "dataset_id" not in event
    assert "event_id" not in event
    assert "user" not in event
    fields = event["fields"]
    assert isinstance(fields, dict)
    assert "Hashes" not in fields
    assert fields["requestParameters"] == '{"a": 1}'
    assert fields["CommandLine"] == "x" * MAX_VALUE_CHARS + "…[truncated 100 chars]"
    assert backend.queries[0][0] == "logs-*"


def test_malformed_response_is_a_tool_error() -> None:
    class Broken(FakeSearch):
        def search(self, index: str, body: dict[str, Any]) -> dict[str, Any]:
            super().search(index, body)
            return {"hits": {}}

    tool = SearchLogsTool(Broken(), T0)
    with pytest.raises(ToolError, match="malformed search response"):
        tool.run(SearchLogsArgs(host="WS1"))


def test_wrong_argument_type() -> None:
    with pytest.raises(ToolError, match="expects SearchLogsArgs"):
        SearchLogsTool(FakeSearch(), T0).run(ToolArgs())


def test_cached_search_stores_slim_response_and_replays(tmp_path: Path) -> None:
    path = tmp_path / "cache.jsonl"
    backend = FakeSearch(events=[EVENT])
    cached = CachedSearch(backend, ResponseCache(path, "read_write"))
    body = {"query": {"term": {"host": "WS1"}}}
    first = cached.search("logs-*", body)
    hit = first["hits"]["hits"][0]["_source"]
    assert "dataset_id" not in hit
    assert hit["raw"] == {"CommandLine": "x" * 400, "requestParameters": {"a": 1}}
    assert cached.search("logs-*", body) == first
    assert len(backend.queries) == 1

    replay = CachedSearch(FakeSearch(), ResponseCache(path, "replay"))
    assert replay.search("logs-*", body) == first
    with pytest.raises(LlmError, match="replay mode"):
        replay.search("logs-*", {"query": {"term": {"host": "other"}}})
