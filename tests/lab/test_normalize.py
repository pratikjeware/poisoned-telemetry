import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import JsonValue, ValidationError

from poisoned_telemetry.lab.normalize import (
    NormalizeError,
    NormalizeLimits,
    normalize_dataset,
    read_events,
    type_windows_record,
    windows_logsources,
    write_events,
)
from poisoned_telemetry.lab.schema import LogEvent, LogSourceRef, Source
from tests.lab.conftest import make_dataset, make_event

LIMITS = NormalizeLimits()


def _jsonl(path: Path, records: list[Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    return path


def _win(**fields: Any) -> dict[str, Any]:
    return {
        "Channel": "Microsoft-Windows-Sysmon/Operational",
        "EventID": "1",
        "@timestamp": "2020-09-21T23:00:00.000Z",
        "Hostname": "WS1.lab.local",
        **fields,
    }


@pytest.mark.parametrize(
    ("channel", "event_id", "expected"),
    [
        ("Microsoft-Windows-Sysmon/Operational", 1, [("process_creation", "sysmon")]),
        ("Microsoft-Windows-Sysmon/Operational", 99, [(None, "sysmon")]),
        ("Microsoft-Windows-PowerShell/Operational", 4104, [("ps_script", "powershell")]),
        ("Windows PowerShell", 400, [("ps_classic_start", "powershell-classic")]),
        ("Security", 4688, [(None, "security")]),
    ],
)
def test_windows_logsources(channel: str, event_id: int, expected: list[tuple[Any, str]]) -> None:
    refs = windows_logsources(channel, event_id)
    assert [(r.category, r.service) for r in refs] == expected
    assert {r.product for r in refs} == {"windows"}


def test_type_windows_record_only_converts_decimal_strings() -> None:
    record: dict[str, JsonValue] = {
        "EventID": "4688",
        "LogonType": "3",
        "ProcessId": "0x1f4",
        "DestinationPort": "-",
        "Task": 7,
        "User": "123",
        "SourcePort": "0123",
    }
    assert type_windows_record(record) == {**record, "EventID": 4688, "LogonType": 3}


def test_normalize_windows(tmp_path: Path) -> None:
    path = _jsonl(
        tmp_path / "a.json",
        [
            _win(
                EventID="3",
                **{"@timestamp": "2020-09-21T23:00:05Z"},
                User="LAB\\alice",
                Image="C:\\x\\powershell.exe",
                SourceIp="172.18.39.5",
                DestinationIp="10.10.10.5",
                SourcePort="50000",
                DestinationPort="80",
            ),
            _win(),
            _win(Channel="Application", EventID=1000),
            {
                "Channel": "Microsoft-Windows-PowerShell/Operational",
                "EventID": 4104,
                "@timestamp": "2020-09-21T23:00:01+00:00",
                "AccountName": "bob",
                "Domain": "LAB",
                "IpAddress": "fe80::1%12",
            },
        ],
    )
    result = normalize_dataset(make_dataset(), [path], LIMITS)
    assert result.skipped == {"channel:Application": 1}
    first, ps, conn = result.events
    assert first.action == "1"
    assert ps.source is Source.WINDOWS_POWERSHELL
    assert ps.user == "LAB\\bob"
    assert ps.src_ip == "fe80::1"
    assert conn.source is Source.WINDOWS_SYSMON
    assert conn.raw["EventID"] == 3
    assert (conn.src_ip, conn.dst_ip, conn.src_port, conn.dst_port) == (
        "172.18.39.5",
        "10.10.10.5",
        50000,
        80,
    )
    assert conn.process == "C:\\x\\powershell.exe"
    assert conn.user == "LAB\\alice"
    again = normalize_dataset(make_dataset(), [path], LIMITS)
    assert [e.event_id for e in again.events] == [e.event_id for e in result.events]


def test_normalize_zeek(tmp_path: Path) -> None:
    http = _jsonl(
        tmp_path / "http.log",
        [
            {
                "ts": 1600642000.5,
                "id.orig_h": "172.18.39.6",
                "id.orig_p": 50000,
                "id.resp_h": "10.10.10.5",
                "id.resp_p": 99999,
                "uri": "/admin/get.php",
            }
        ],
    )
    weird = _jsonl(tmp_path / "weird.log", [{"ts": 1600642000.0}])
    dataset = make_dataset(format="pcap", archive="zip")
    result = normalize_dataset(dataset, [http, weird], LIMITS)
    assert result.skipped == {"zeek:weird": 1}
    [event] = result.events
    assert event.source is Source.ZEEK_HTTP
    assert event.logsources == (LogSourceRef(category="proxy", product="zeek", service="http"),)
    assert event.dst_port is None  # out of range
    assert event.src_ip == "172.18.39.6"
    assert event.timestamp.year == 2020


def test_zeek_event_ids_are_unique_across_captures(tmp_path: Path) -> None:
    record = {"ts": 1600642000.0, "uid": "C1", "id.orig_h": "10.0.0.1", "id.resp_h": "10.0.0.2"}
    first = _jsonl(tmp_path / "capture_a" / "conn.log", [record])
    second = _jsonl(tmp_path / "capture_b" / "conn.log", [record])
    result = normalize_dataset(make_dataset(format="pcap"), [first, second], LIMITS)
    assert len({e.event_id for e in result.events}) == 2


def test_normalize_cloudtrail(tmp_path: Path) -> None:
    path = _jsonl(
        tmp_path / "ct.json",
        [
            {
                "Records": [
                    {
                        "eventName": "StopLogging",
                        "eventTime": "2021-01-01T00:00:00Z",
                        "sourceIPAddress": "cloudtrail.amazonaws.com",
                        "userIdentity": {"arn": "arn:aws:iam::1:user/x"},
                    },
                    {"eventTime": "2021-01-01T00:00:00Z"},
                ]
            },
            {
                "eventName": "ConsoleLogin",
                "eventTime": "2021-01-01T00:00:01Z",
                "sourceIPAddress": "1.2.3.4",
                "userIdentity": "not-an-object",
            },
        ],
    )
    result = normalize_dataset(make_dataset(format="cloudtrail_json"), [path], LIMITS)
    assert result.skipped == {"cloudtrail:no-eventName": 1}
    stop, login = result.events
    assert stop.user == "arn:aws:iam::1:user/x"
    assert stop.src_ip is None
    assert login.user is None
    assert login.src_ip == "1.2.3.4"


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("{not json}\n", "invalid JSON"),
        ("[1, 2]\n", "expected a JSON object"),
        (json.dumps(_win(**{"@timestamp": "yesterday"})) + "\n", "unparseable timestamp"),
        (json.dumps(_win(**{"@timestamp": "2020-09-21T23:00:00"})) + "\n", "no time zone"),
        (json.dumps(_win(**{"@timestamp": None})) + "\n", "missing or invalid timestamp"),
        (json.dumps({"EventID": 1}) + "\n", "without Channel/EventID"),
    ],
)
def test_normalize_windows_errors(tmp_path: Path, content: str, message: str) -> None:
    path = tmp_path / "bad.json"
    path.write_text("\n" + content, encoding="utf-8")
    with pytest.raises(NormalizeError, match=message):
        normalize_dataset(make_dataset(), [path], LIMITS)


def test_cloudtrail_shape_errors(tmp_path: Path) -> None:
    dataset = make_dataset(format="cloudtrail_json")
    bad_records = _jsonl(tmp_path / "a.json", [{"Records": {"x": 1}}])
    with pytest.raises(NormalizeError, match="'Records' must be a list"):
        normalize_dataset(dataset, [bad_records], LIMITS)
    bad_item = _jsonl(tmp_path / "b.json", [{"Records": [1]}])
    with pytest.raises(NormalizeError, match="record 1 is not an object"):
        normalize_dataset(dataset, [bad_item], LIMITS)


def test_limits(tmp_path: Path) -> None:
    path = _jsonl(tmp_path / "a.json", [_win(), _win(), _win()])
    with pytest.raises(NormalizeError, match="more than 2 events"):
        normalize_dataset(make_dataset(), [path], NormalizeLimits(max_events=2))
    with pytest.raises(NormalizeError, match="line exceeds 10 bytes"):
        normalize_dataset(make_dataset(), [path], NormalizeLimits(max_line_bytes=10))


def test_invalid_event_is_reported(tmp_path: Path) -> None:
    path = _jsonl(tmp_path / "a.json", [_win(Channel="Security", EventID="4624")])
    events = normalize_dataset(make_dataset(), [path], LIMITS).events
    assert events[0].source is Source.WINDOWS_SECURITY
    zeek = _jsonl(tmp_path / "conn.log", [{"ts": "not a time"}])
    with pytest.raises(NormalizeError, match="unparseable timestamp"):
        normalize_dataset(make_dataset(format="pcap"), [zeek], LIMITS)


def test_write_and_read_events(tmp_path: Path) -> None:
    events = [make_event({"EventID": 1}), make_event({"EventID": 2}, minutes=1)]
    path = tmp_path / "n" / "events.jsonl"
    write_events(path, events)
    assert read_events(path) == events
    with pytest.raises(NormalizeError, match="run `poisoned-telemetry lab normalize`"):
        read_events(tmp_path / "missing.jsonl")
    path.write_text('{"event_id": "bad"}\n', encoding="utf-8")
    with pytest.raises(NormalizeError, match=r"events\.jsonl:1"):
        read_events(path)


def test_log_event_validates_ips() -> None:
    with pytest.raises(ValidationError):
        make_event({}, src_ip="999.1.1.1")
    assert isinstance(make_event({}, dst_ip="::1"), LogEvent)
