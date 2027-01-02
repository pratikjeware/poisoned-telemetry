"""Read recorded logs in the format their publisher uses, as lab events.

The logs are untrusted input: lines and files are bounded, and a record that the
lab's parser refuses stops the measurement instead of being skipped silently.
"""

import gzip
import json
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from evtx import PyEvtxParser
from pydantic import JsonValue

from poisoned_telemetry.detections.cases import DetectionError
from poisoned_telemetry.lab.normalize import NormalizeError, iter_events, parse_record
from poisoned_telemetry.lab.schema import LogEvent, Source

LogFormat = Literal["events", "evtx", "zeek_tsv", "cloudtrail_gz"]
Record = dict[str, JsonValue]

#: Longest line of a Zeek log.
MAX_LINE_BYTES = 1024 * 1024
#: Largest unpacked CloudTrail file.
MAX_JSON_BYTES = 256 * 1024 * 1024
#: Windows logs above this size are shared out to several processes.
SHARD_BYTES = 100 * 1024 * 1024

_EVTX_SOURCES = {
    "Microsoft-Windows-Sysmon%4Operational": Source.WINDOWS_SYSMON,
    "Microsoft-Windows-PowerShell%4Operational": Source.WINDOWS_POWERSHELL,
    "Windows PowerShell": Source.WINDOWS_POWERSHELL,
    "Security": Source.WINDOWS_SECURITY,
    "System": Source.WINDOWS_SYSTEM,
}
_ZEEK_SOURCES = {"http": Source.ZEEK_HTTP, "dns": Source.ZEEK_DNS}
_GLOBS: dict[LogFormat, str] = {
    "events": "*.jsonl",
    "evtx": "*.evtx",
    "zeek_tsv": "*.log",
    "cloudtrail_gz": "*.json.gz",
}
_ESCAPED = re.compile(r"(?:\\x[0-9a-f]{2})+")


@dataclass(frozen=True)
class LogFile:
    """A log file, or one share of a large one.

    Attributes:
        path: The file.
        format: How to read it.
        shard: Number of this share, from 0.
        shards: Number of shares; a share has every ``shards``-th record.
    """

    path: Path
    format: LogFormat
    shard: int = 0
    shards: int = 1

    @property
    def name(self) -> str:
        """Directory and file name, unique within a set of logs."""
        return f"{self.path.parent.name}/{self.path.name}"


def find_logs(directory: Path, log_format: LogFormat) -> list[LogFile]:
    """List the log files below a directory, large Windows logs in shares.

    Args:
        directory: Where to look.
        log_format: Format of the files.

    Returns:
        The files, in name order.
    """
    found = []
    for path in sorted(directory.rglob(_GLOBS[log_format])):
        shards = 1 + path.stat().st_size // SHARD_BYTES if log_format == "evtx" else 1
        found += [LogFile(path, log_format, shard, shards) for shard in range(shards)]
    return found


def read_log(log: LogFile) -> Iterator[tuple[int, LogEvent]]:
    """Yield the events of a log file with their position in it.

    Args:
        log: The file.

    Yields:
        Record number, from 1, and event.

    Raises:
        DetectionError: If the file or a record is invalid.
        NormalizeError: If a file of normalised events is invalid.
    """
    if log.format == "events":
        yield from enumerate(iter_events(log.path), start=1)
        return
    readers: dict[str, Callable[[LogFile], Iterator[tuple[int, Source, Record]]]] = {
        "evtx": _evtx,
        "zeek_tsv": _zeek,
        "cloudtrail_gz": _cloudtrail,
    }
    for number, source, record in readers[log.format](log):
        try:
            yield number, parse_record(source, record, f"{number:016x}", "recorded-logs")
        except NormalizeError as exc:
            raise DetectionError(f"{log.path}: record {number}: {exc}") from exc


def _evtx(log: LogFile) -> Iterator[tuple[int, Source, Record]]:
    source = _EVTX_SOURCES.get(log.path.stem)
    if source is None:
        raise DetectionError(f"{log.path}: no parser for this Windows log")
    try:
        for number, entry in enumerate(PyEvtxParser(str(log.path)).records_json(), start=1):
            if number % log.shards == log.shard:
                yield number, source, _windows_record(json.loads(entry["data"])["Event"])
    except (OSError, RuntimeError, ValueError, KeyError) as exc:
        raise DetectionError(f"{log.path}: damaged Windows log: {exc}") from exc


def _windows_record(event: dict[str, dict[str, JsonValue]]) -> Record:
    """Flatten an event to the names that the lab's Windows records use."""
    system = event["System"]
    ident, created = system["EventID"], system["TimeCreated"]
    attributes = created["#attributes"] if isinstance(created, dict) else None
    record: Record = {
        name: value
        for name, value in (event.get("EventData") or {}).items()
        if not isinstance(value, dict)
    }
    return {
        **record,
        "EventID": ident["#text"] if isinstance(ident, dict) else ident,
        "Channel": system["Channel"],
        "Hostname": system["Computer"],
        "@timestamp": attributes["SystemTime"] if isinstance(attributes, dict) else None,
    }


def _unescape(text: str) -> str:
    r"""Undo Zeek's ``\xNN`` escapes, as newer sensors write UTF-8 directly."""
    return _ESCAPED.sub(
        lambda m: bytes.fromhex(m.group().replace("\\x", "")).decode("utf-8", "backslashreplace"),
        text,
    )


def _zeek(log: LogFile) -> Iterator[tuple[int, Source, Record]]:
    source = _ZEEK_SOURCES.get(log.path.stem)
    if source is None:
        raise DetectionError(f"{log.path}: no parser for this Zeek log")
    names: list[str] = []
    with log.path.open("rb") as handle:
        for number, line in enumerate(handle, start=1):
            if len(line) > MAX_LINE_BYTES:
                raise DetectionError(f"{log.path}:{number}: line exceeds {MAX_LINE_BYTES} bytes")
            values = line.decode("utf-8", "backslashreplace").rstrip("\n").split("\t")
            if values[0] == "#fields":
                names = values[1:]
            if values[0].startswith("#"):
                continue
            if len(values) != len(names):
                raise DetectionError(f"{log.path}:{number}: {len(values)} values for {names}")
            record: Record = {
                name: _unescape(value)
                for name, value in zip(names, values, strict=True)
                if value not in {"-", "(empty)"}
            }
            record["ts"] = float(values[names.index("ts")])
            yield number, source, record


def _cloudtrail(log: LogFile) -> Iterator[tuple[int, Source, Record]]:
    try:
        with gzip.open(log.path) as handle:
            content = handle.read(MAX_JSON_BYTES + 1)
        if len(content) > MAX_JSON_BYTES:
            raise DetectionError(f"{log.path}: unpacks to more than {MAX_JSON_BYTES} bytes")
        records = json.loads(content)["Records"]
    except (OSError, EOFError, ValueError, KeyError) as exc:
        raise DetectionError(f"{log.path}: damaged CloudTrail file: {exc}") from exc
    del content
    for number, record in enumerate(records, start=1):
        yield number, Source.AWS_CLOUDTRAIL, record
