"""Readers for recorded logs, and the list of logs to download."""

import gzip
import hashlib
import json
import tarfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import requests
from pydantic import JsonValue
from typer.testing import CliRunner

from poisoned_telemetry.cli import app
from poisoned_telemetry.detections import readers
from poisoned_telemetry.detections.cases import DetectionError
from poisoned_telemetry.detections.logs import LogManifest, LogStore, load_log_manifest
from poisoned_telemetry.detections.readers import LogFile, find_logs, read_log
from poisoned_telemetry.lab.schema import LogEvent, Source
from tests.conftest import MAX_BYTES, REPO_ROOT, WriteYaml

runner = CliRunner()
LOGS = REPO_ROOT / "detections/logs.yaml"
#: First Windows PowerShell log of evtx-baseline v0.8.5 (Apache-2.0), 54 records.
SAMPLE = REPO_ROOT / "tests/data/evtx/Windows PowerShell.evtx.gz"
ZEEK = (
    "#separator \\x09\n#fields\tts\tid.orig_h\thost\turi\tuser_agent\ttags\n"
    "#types\ttime\taddr\tstring\tstring\tstring\tset[enum]\n"
    "1493727739.369385\t10.0.0.5\twww.example.com\t/caf\\xc3\\xa9\t-\t(empty)\n"
    "#close\t2017-05-02-15-55-58\n"
)


def _events(path: Path, log_format: readers.LogFormat) -> list[tuple[int, LogEvent]]:
    return list(read_log(LogFile(path, log_format)))


@pytest.fixture
def evtx(tmp_path: Path) -> Path:
    path = tmp_path / "Windows PowerShell.evtx"
    path.write_bytes(gzip.decompress(SAMPLE.read_bytes()))
    return path


def test_evtx(evtx: Path) -> None:
    events = _events(evtx, "evtx")
    assert [number for number, _ in events] == list(range(1, 55))
    first = events[0][1]
    assert first.source is Source.WINDOWS_POWERSHELL
    assert (first.action, first.timestamp.year) == ("600", 2022)
    assert first.raw["Channel"] == "Windows PowerShell"


def test_evtx_shares_cover_every_record_once(evtx: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(readers, "SHARD_BYTES", 30_000)
    shares = find_logs(evtx.parent, "evtx")
    assert len(shares) == 3
    numbers = [number for share in shares for number, _ in read_log(share)]
    assert sorted(numbers) == list(range(1, 55))


def test_windows_event_fields() -> None:
    event: dict[str, dict[str, JsonValue]] = {
        "System": {
            "EventID": {"#attributes": {"Qualifiers": 0}, "#text": 7045},
            "TimeCreated": {"#attributes": {"SystemTime": "2022-04-04T07:59:56.3568745Z"}},
            "Channel": "System",
            "Computer": "ws",
        },
        "EventData": {"ServiceName": "upd", "Data": {"#text": ["a"]}},
    }
    record = readers._windows_record(event)
    assert record["ServiceName"] == "upd"
    assert record["EventID"] == 7045
    assert "Data" not in record


def test_damaged_or_unknown_windows_logs(tmp_path: Path) -> None:
    (tmp_path / "Security.evtx").write_bytes(b"not a log")
    with pytest.raises(DetectionError, match="damaged"):
        _events(tmp_path / "Security.evtx", "evtx")
    with pytest.raises(DetectionError, match="no parser"):
        _events(tmp_path / "Setup.evtx", "evtx")


def test_zeek(tmp_path: Path) -> None:
    (tmp_path / "http.log").write_text(ZEEK, encoding="ascii")
    ((number, event),) = _events(tmp_path / "http.log", "zeek_tsv")
    assert number == 4
    assert event.raw["uri"] == "/caf\u00e9"
    assert "user_agent" not in event.raw
    assert "tags" not in event.raw
    assert event.src_ip == "10.0.0.5"


@pytest.mark.parametrize(
    ("name", "text", "message"),
    [
        ("http.log", ZEEK.replace("\t-\t", "\t"), "values for"),
        ("http.log", "x" * 50, "exceeds"),
        ("conn.log", ZEEK, "no parser"),
    ],
)
def test_bad_zeek_logs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, text: str, message: str
) -> None:
    if message == "exceeds":
        monkeypatch.setattr(readers, "MAX_LINE_BYTES", 40)
    (tmp_path / name).write_text(text, encoding="ascii")
    with pytest.raises(DetectionError, match=message):
        _events(tmp_path / name, "zeek_tsv")


def _cloudtrail(path: Path, content: Any) -> Path:
    path.write_bytes(gzip.compress(json.dumps(content).encode()))
    return path


def test_cloudtrail(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    record = {"eventTime": "2020-01-01T00:00:00Z", "eventName": "ListBuckets"}
    path = _cloudtrail(tmp_path / "a.json.gz", {"Records": [record]})
    ((_, event),) = _events(path, "cloudtrail_gz")
    assert event.action == "ListBuckets"
    monkeypatch.setattr(readers, "MAX_JSON_BYTES", 10)
    with pytest.raises(DetectionError, match="unpacks to more"):
        _events(path, "cloudtrail_gz")


def test_bad_cloudtrail(tmp_path: Path) -> None:
    with pytest.raises(DetectionError, match="damaged"):
        _events(_cloudtrail(tmp_path / "a.json.gz", {}), "cloudtrail_gz")
    path = _cloudtrail(tmp_path / "b.json.gz", {"Records": [{"eventName": "X"}]})
    with pytest.raises(DetectionError, match="record 1"):
        _events(path, "cloudtrail_gz")


def test_committed_list_of_logs() -> None:
    sets = load_log_manifest(LOGS, MAX_BYTES).sets
    assert set(sets) == {"lab", "windows", "web", "cloudtrail"}
    assert sum(file.bytes for logs in sets.values() for file in logs.files) < 600_000_000


@pytest.mark.parametrize(
    "changes", [{"base_url": "https://example.com/"}, {"format": "csv"}, {"licence": " "}]
)
def test_invalid_lists(write_yaml: WriteYaml, changes: dict[str, str], tmp_path: Path) -> None:
    logs = {"about": "a", "licence": "l", "homepage": "https://example.com", "format": "events"}
    data = {"schema_version": "0.1", "sets": {"mine": {**logs, **changes}}}
    with pytest.raises(DetectionError):
        load_log_manifest(write_yaml(data), MAX_BYTES)
    with pytest.raises(DetectionError, match="not found"):
        load_log_manifest(tmp_path / "none.yaml", MAX_BYTES)


class _Response:
    status_code = 200

    def __init__(self, body: bytes) -> None:
        self._body = body

    def iter_content(self, chunk_size: int) -> Iterator[bytes]:
        assert chunk_size > 0
        yield self._body

    def close(self) -> None:
        """Nothing to release."""


class _Session:
    """Serves one archive and remembers the addresses."""

    def __init__(self, body: bytes) -> None:
        self.body = body
        self.urls: list[str] = []

    def __enter__(self) -> "_Session":
        return self

    def __exit__(self, *_: object) -> None:
        """Nothing to close."""

    def get(self, url: str, *, stream: bool, timeout: float) -> _Response:
        assert stream
        assert timeout > 0
        self.urls.append(url)
        return _Response(self.body)


@pytest.fixture
def archive(tmp_path: Path) -> bytes:
    (tmp_path / "http.log").write_text(ZEEK, encoding="ascii")
    with tarfile.open(tmp_path / "logs.tar", "w") as tar:
        tar.add(tmp_path / "http.log", "logs/http.log")
    return (tmp_path / "logs.tar").read_bytes()


def _manifest(archive: bytes) -> dict[str, Any]:
    file = {
        "id": "one-capture",
        "path": "one/logs.tar",
        "bytes": len(archive),
        "sha256": hashlib.sha256(archive).hexdigest(),
        "archive": "tar",
        "members": ["http.log"],
    }
    logs = {
        "about": "One request.",
        "licence": "None stated",
        "homepage": "https://example.com/about",
        "format": "zeek_tsv",
        "base_url": "https://example.com/",
        "files": [file],
    }
    return {"schema_version": "0.1", "sets": {"mine": logs}}


def test_fetch_then_list_files(tmp_path: Path, archive: bytes) -> None:
    manifest = LogManifest.model_validate(_manifest(archive))
    logs = manifest.select(["mine"])["mine"]
    store = LogStore(tmp_path / "benign", tmp_path / "none")
    with pytest.raises(DetectionError, match="detection fetch --set mine"):
        store.files("mine", logs)
    session = _Session(archive)
    assert store.fetch("mine", logs, session, 1.0) == 1
    assert store.fetch("mine", logs, session, 1.0) == 0  # already there
    assert session.urls == ["https://example.com/one/logs.tar"]
    assert [log.name for log in store.files("mine", logs)] == ["one-capture/http.log"]
    with pytest.raises(DetectionError, match="unknown set"):
        manifest.select(["other"])


def test_two_files_with_one_id(archive: bytes) -> None:
    data = _manifest(archive)
    data["sets"]["mine"]["files"] *= 2
    with pytest.raises(ValueError, match="same id"):
        LogManifest.model_validate(data)


def test_fetch_command(
    tmp_path: Path, archive: bytes, write_yaml: WriteYaml, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = write_yaml(_manifest(archive), "logs.yaml")
    env = {"PT_DETECTION_LOGS_PATH": str(path), "PT_LAB_DATA_DIR": str(tmp_path / "data")}
    monkeypatch.setattr(requests, "Session", lambda: _Session(archive))
    result = runner.invoke(app, ["detection", "fetch"], env=env)
    assert result.exit_code == 0
    assert "mine: 1 of 1 files downloaded" in result.stdout
    monkeypatch.setattr(requests, "Session", lambda: _Session(archive + b"x"))
    env["PT_LAB_DATA_DIR"] = str(tmp_path / "other")
    assert runner.invoke(app, ["detection", "fetch"], env=env).exit_code == 1
