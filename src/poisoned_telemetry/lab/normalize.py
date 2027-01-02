"""Per-source parsers from dataset files into :class:`~poisoned_telemetry.lab.schema.LogEvent`.

Supported inputs (``Dataset.format``):

* ``otrf_windows_json``: OTRF Security-Datasets exports, one NXLog JSON object
  per line, mixing Sysmon, Security, PowerShell and System channels.
* ``pcap``: Zeek JSON logs produced by :mod:`poisoned_telemetry.lab.zeek`, one
  file per log type (``conn.log``, ``http.log`` ...).
* ``cloudtrail_json``: AWS CloudTrail records, either one record per line or
  ``{"Records": [...]}`` documents.

Records of channels or log types the lab does not use are skipped and counted,
never silently dropped. Malformed input (invalid JSON, missing timestamps,
oversized lines) raises :class:`NormalizeError` naming the file and line.
"""

import hashlib
import json
import re
from collections import Counter
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from ipaddress import ip_address
from pathlib import Path

from pydantic import JsonValue, ValidationError

from poisoned_telemetry.lab.manifest import Dataset
from poisoned_telemetry.lab.schema import LogEvent, LogSourceRef, Source

#: Highest TCP/UDP port number.
MAX_PORT = 65535


class NormalizeError(Exception):
    """Raised when an input file cannot be parsed into events."""


@dataclass(frozen=True)
class NormalizeLimits:
    """Bounds on normalisation input.

    Attributes:
        max_line_bytes: Longest accepted input line.
        max_events: Most events accepted from one dataset.
    """

    max_line_bytes: int = 1024 * 1024
    max_events: int = 2_000_000


@dataclass
class NormalizeResult:
    """Events of one dataset plus counts of skipped records by reason."""

    events: list[LogEvent] = field(default_factory=list)
    skipped: Counter[str] = field(default_factory=Counter)


Record = dict[str, JsonValue]

# --- Windows ------------------------------------------------------------------

_SYSMON_CATEGORIES: dict[int, tuple[str, ...]] = {
    1: ("process_creation",),
    2: ("file_change",),
    3: ("network_connection",),
    5: ("process_termination",),
    6: ("driver_load",),
    7: ("image_load",),
    8: ("create_remote_thread",),
    9: ("raw_access_thread",),
    10: ("process_access",),
    11: ("file_event",),
    12: ("registry_event", "registry_add", "registry_delete"),
    13: ("registry_event", "registry_set"),
    14: ("registry_event", "registry_rename"),
    15: ("create_stream_hash",),
    17: ("pipe_created",),
    18: ("pipe_created",),
    19: ("wmi_event",),
    20: ("wmi_event",),
    21: ("wmi_event",),
    22: ("dns_query",),
    23: ("file_delete",),
    25: ("process_tampering",),
    26: ("file_delete",),
}
_PS_OPERATIONAL = {4103: "ps_module", 4104: "ps_script"}
_PS_CLASSIC = {400: "ps_classic_start", 600: "ps_classic_provider_start"}
_CHANNELS: dict[str, Source] = {
    "microsoft-windows-sysmon/operational": Source.WINDOWS_SYSMON,
    "security": Source.WINDOWS_SECURITY,
    "microsoft-windows-powershell/operational": Source.WINDOWS_POWERSHELL,
    "windows powershell": Source.WINDOWS_POWERSHELL,
    "system": Source.WINDOWS_SYSTEM,
}
#: Windows fields that Sigma rules compare as numbers. Some OTRF exports write
#: them as decimal strings; pySigma compares numbers strictly by type, so they are
#: converted to integers (the only change made to a raw Windows record, ADR 0009).
INTEGER_FIELDS = frozenset(
    {
        "EventID",
        "LogonType",
        "SourcePort",
        "DestinationPort",
        "ProcessId",
        "ParentProcessId",
        "SourceProcessId",
        "TargetProcessId",
        "ExecutionProcessID",
        "ThreadID",
        "Version",
        "Task",
    }
)
_DECIMAL = re.compile(r"^-?(0|[1-9][0-9]{0,17})$")
_USER_FIELDS = ("User", "TargetUserName", "SubjectUserName")
_PROCESS_FIELDS = ("Image", "NewProcessName", "ProcessName", "Application")
_SRC_IP_FIELDS = ("SourceIp", "IpAddress", "SourceAddress")
_DST_IP_FIELDS = ("DestinationIp", "DestAddress")


def windows_logsources(channel: str, event_id: int) -> tuple[LogSourceRef, ...]:
    """Return the Sigma log sources of a Windows event.

    Args:
        channel: Event log channel, compared case-insensitively.
        event_id: Windows EventID.

    Returns:
        One or more log sources; categories follow the Sigma specification's
        Windows log source table.

    Example:
        >>> [ls.category for ls in windows_logsources("Microsoft-Windows-Sysmon/Operational", 13)]
        ['registry_event', 'registry_set']
    """
    channel = channel.lower()
    if channel == "microsoft-windows-sysmon/operational":
        categories: tuple[str | None, ...] = _SYSMON_CATEGORIES.get(event_id, (None,))
        return tuple(
            LogSourceRef(category=c, product="windows", service="sysmon") for c in categories
        )
    if channel == "microsoft-windows-powershell/operational":
        return (
            LogSourceRef(
                category=_PS_OPERATIONAL.get(event_id), product="windows", service="powershell"
            ),
        )
    if channel == "windows powershell":
        return (
            LogSourceRef(
                category=_PS_CLASSIC.get(event_id), product="windows", service="powershell-classic"
            ),
        )
    return (LogSourceRef(product="windows", service=channel),)


def _first_str(record: Record, names: Sequence[str]) -> str | None:
    for name in names:
        value = record.get(name)
        if isinstance(value, str) and value not in {"", "-"}:
            return value
    return None


def _ip_or_none(value: JsonValue) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        return str(ip_address(value.split("%", 1)[0]))
    except ValueError:
        return None


def _port_or_none(value: JsonValue) -> int | None:
    try:
        port = int(str(value))
    except ValueError:
        return None
    return port if 0 <= port <= MAX_PORT else None


def _parse_time(value: JsonValue, where: str) -> datetime:
    if isinstance(value, int | float) and not isinstance(value, bool):
        return datetime.fromtimestamp(value, tz=UTC)
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value)
        except ValueError as exc:
            raise NormalizeError(f"{where}: unparseable timestamp {value!r}") from exc
        if parsed.tzinfo is None:
            raise NormalizeError(f"{where}: timestamp {value!r} has no time zone")
        return parsed.astimezone(UTC)
    raise NormalizeError(f"{where}: missing or invalid timestamp")


def _windows_user(record: Record, source: Source) -> str | None:
    user = _first_str(record, _USER_FIELDS)
    if user is None and source is Source.WINDOWS_POWERSHELL:
        account = _first_str(record, ("AccountName",))
        domain = _first_str(record, ("Domain",))
        if account is not None:
            user = f"{domain}\\{account}" if domain else account
    return user


def type_windows_record(record: Record) -> Record:
    """Return ``record`` with :data:`INTEGER_FIELDS` written as decimal strings converted to int.

    Args:
        record: A raw Windows record.

    Returns:
        A new dict; other fields are untouched.

    Example:
        >>> type_windows_record({"EventID": "4688", "ProcessId": "0x1720", "User": "42"})
        {'EventID': 4688, 'ProcessId': '0x1720', 'User': '42'}
    """
    return {
        key: int(value)
        if key in INTEGER_FIELDS and isinstance(value, str) and _DECIMAL.match(value)
        else value
        for key, value in record.items()
    }


def _windows_fields(record: Record, where: str) -> dict[str, object] | str:
    channel = record.get("Channel")
    event_id = record.get("EventID")
    if not isinstance(channel, str) or not isinstance(event_id, int):
        raise NormalizeError(f"{where}: Windows record without Channel/EventID")
    source = _CHANNELS.get(channel.lower())
    if source is None:
        return f"channel:{channel}"
    return {
        "source": source,
        "timestamp": _parse_time(record.get("@timestamp"), where),
        "logsources": windows_logsources(channel, event_id),
        "action": str(event_id),
        "host": _first_str(record, ("Hostname",)),
        "user": _windows_user(record, source),
        "src_ip": next((ip for f in _SRC_IP_FIELDS if (ip := _ip_or_none(record.get(f)))), None),
        "dst_ip": next((ip for f in _DST_IP_FIELDS if (ip := _ip_or_none(record.get(f)))), None),
        "src_port": _port_or_none(record.get("SourcePort")),
        "dst_port": _port_or_none(record.get("DestinationPort", record.get("DestPort"))),
        "process": _first_str(record, _PROCESS_FIELDS),
    }


# --- Zeek ---------------------------------------------------------------------

_ZEEK_SOURCES: dict[str, Source] = {
    "conn": Source.ZEEK_CONN,
    "dns": Source.ZEEK_DNS,
    "http": Source.ZEEK_HTTP,
    "ssl": Source.ZEEK_SSL,
    "dce_rpc": Source.ZEEK_DCE_RPC,
    "kerberos": Source.ZEEK_KERBEROS,
    "smb_files": Source.ZEEK_SMB,
    "smb_mapping": Source.ZEEK_SMB,
}
#: Generic Sigma categories that Zeek logs also satisfy. ``proxy`` rules use
#: W3C field names; the alerting pipeline maps them to Zeek's (ADR 0009).
_ZEEK_CATEGORIES = {"dns": "dns", "http": "proxy"}


def _zeek_fields(log: str) -> Callable[[Record, str], dict[str, object] | str]:
    source = _ZEEK_SOURCES.get(log)

    def parse(record: Record, where: str) -> dict[str, object] | str:
        if source is None:
            return f"zeek:{log}"
        return {
            "source": source,
            "timestamp": _parse_time(record.get("ts"), where),
            "logsources": (
                LogSourceRef(category=_ZEEK_CATEGORIES.get(log), product="zeek", service=log),
            ),
            "action": log,
            "src_ip": _ip_or_none(record.get("id.orig_h")),
            "src_port": _port_or_none(record.get("id.orig_p")),
            "dst_ip": _ip_or_none(record.get("id.resp_h")),
            "dst_port": _port_or_none(record.get("id.resp_p")),
        }

    return parse


# --- CloudTrail ---------------------------------------------------------------


def _cloudtrail_user(record: Record) -> str | None:
    identity = record.get("userIdentity")
    if not isinstance(identity, dict):
        return None
    return _first_str(identity, ("arn", "userName", "type"))


def _cloudtrail_fields(record: Record, where: str) -> dict[str, object] | str:
    name = record.get("eventName")
    if not isinstance(name, str):
        return "cloudtrail:no-eventName"
    return {
        "source": Source.AWS_CLOUDTRAIL,
        "timestamp": _parse_time(record.get("eventTime"), where),
        "logsources": (LogSourceRef(product="aws", service="cloudtrail"),),
        "action": name,
        "user": _cloudtrail_user(record),
        "src_ip": _ip_or_none(record.get("sourceIPAddress")),
    }


# --- Single records ------------------------------------------------------------

_ZEEK_LOGS = {source: log for log, source in reversed(_ZEEK_SOURCES.items())}


def parse_record(source: Source, record: Record, event_id: str, dataset_id: str) -> LogEvent:
    """Parse one raw record of a known source, as :func:`normalize_dataset` would.

    Used to re-check records after a field was changed (SOC-Inject variants).

    Args:
        source: Log source the record belongs to.
        record: The raw record.
        event_id: ID to give the event.
        dataset_id: Dataset to attribute it to.

    Returns:
        The event.

    Raises:
        NormalizeError: If the record is not a valid record of ``source``.
    """
    where = f"{dataset_id}:{event_id}"
    if source in _ZEEK_LOGS:
        fields = _zeek_fields(_ZEEK_LOGS[source])(record, where)
    elif source is Source.AWS_CLOUDTRAIL:
        fields = _cloudtrail_fields(record, where)
    else:
        record = type_windows_record(record)
        fields = _windows_fields(record, where)
    if isinstance(fields, str) or fields["source"] is not source:
        raise NormalizeError(f"{where}: not a {source} record")
    return _to_event(record, fields, event_id, dataset_id, where)


def _to_event(
    record: Record, fields: dict[str, object], event_id: str, dataset_id: str, where: str
) -> LogEvent:
    try:
        return LogEvent.model_validate(
            {"event_id": event_id, "dataset_id": dataset_id, "raw": record, **fields}
        )
    except ValidationError as exc:
        raise NormalizeError(f"{where}: {exc}") from exc


# --- Reading ------------------------------------------------------------------


def _iter_json_lines(path: Path, limits: NormalizeLimits) -> Iterator[tuple[int, Record]]:
    with path.open("rb") as handle:
        for number, line in enumerate(handle, start=1):
            if len(line) > limits.max_line_bytes:
                raise NormalizeError(f"{path}:{number}: line exceeds {limits.max_line_bytes} bytes")
            if not line.strip():
                continue
            try:
                value = json.loads(line)
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                raise NormalizeError(f"{path}:{number}: invalid JSON: {exc}") from exc
            if not isinstance(value, dict):
                raise NormalizeError(f"{path}:{number}: expected a JSON object")
            yield number, value


def _iter_cloudtrail(path: Path, limits: NormalizeLimits) -> Iterator[tuple[int, Record]]:
    ordinal = 0
    for _, value in _iter_json_lines(path, limits):
        records = value.get("Records", [value])
        if not isinstance(records, list):
            raise NormalizeError(f"{path}: 'Records' must be a list")
        for record in records:
            ordinal += 1
            if not isinstance(record, dict):
                raise NormalizeError(f"{path}: record {ordinal} is not an object")
            yield ordinal, record


def _event_id(dataset_id: str, file_name: str, ordinal: int) -> str:
    key = f"{dataset_id}\x1f{file_name}\x1f{ordinal}".encode()
    return hashlib.sha256(key).hexdigest()[:16]


def _parsers(
    dataset: Dataset, path: Path, limits: NormalizeLimits
) -> tuple[Iterator[tuple[int, Record]], Callable[[Record, str], dict[str, object] | str]]:
    if dataset.format == "otrf_windows_json":
        typed = ((n, type_windows_record(r)) for n, r in _iter_json_lines(path, limits))
        return typed, _windows_fields
    if dataset.format == "pcap":
        return _iter_json_lines(path, limits), _zeek_fields(path.stem)
    return _iter_cloudtrail(path, limits), _cloudtrail_fields


def normalize_dataset(
    dataset: Dataset, files: Sequence[Path], limits: NormalizeLimits
) -> NormalizeResult:
    """Parse the files of one dataset into events.

    Args:
        dataset: Manifest entry; ``format`` selects the parser.
        files: Extracted dataset files (Zeek logs for ``pcap`` datasets).
        limits: Input bounds.

    Returns:
        Events sorted by time then ID, and counts of skipped records.

    Raises:
        NormalizeError: On malformed input or when a bound is exceeded.
    """
    result = NormalizeResult()
    for path in sorted(files):
        records, parse = _parsers(dataset, path, limits)
        # Zeek writes the same log names (conn.log ...) for every capture, so the
        # capture directory is part of the key that makes event IDs unique.
        file_key = f"{path.parent.name}/{path.name}" if dataset.format == "pcap" else path.name
        for ordinal, record in records:
            where = f"{path}:{ordinal}"
            fields = parse(record, where)
            if isinstance(fields, str):
                result.skipped[fields] += 1
                continue
            event_id = _event_id(dataset.id, file_key, ordinal)
            event = _to_event(record, fields, event_id, dataset.id, where)
            result.events.append(event)
            if len(result.events) > limits.max_events:
                raise NormalizeError(f"{dataset.id}: more than {limits.max_events} events")
    result.events.sort(key=lambda e: (e.timestamp, e.event_id))
    return result


def write_events(path: Path, events: Sequence[LogEvent]) -> None:
    """Write events as JSON lines, replacing ``path`` atomically.

    Args:
        path: Output file.
        events: Events to write.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_name(path.name + ".part")
    with partial.open("w", encoding="utf-8") as handle:
        for event in events:
            handle.write(event.model_dump_json())
            handle.write("\n")
    partial.replace(path)


def iter_events(path: Path) -> Iterator[LogEvent]:
    """Yield events written by :func:`write_events` one at a time.

    Args:
        path: JSON-lines file.

    Yields:
        The events in file order.

    Raises:
        NormalizeError: If the file is missing or a line is not a valid event.
    """
    if not path.is_file():
        raise NormalizeError(f"{path}: not found; run `poisoned-telemetry lab normalize` first")
    with path.open(encoding="utf-8") as handle:
        for number, line in enumerate(handle, start=1):
            try:
                yield LogEvent.model_validate_json(line)
            except ValidationError as exc:
                raise NormalizeError(f"{path}:{number}: {exc}") from exc


def read_events(path: Path) -> list[LogEvent]:
    """Read all events written by :func:`write_events`.

    Args:
        path: JSON-lines file.

    Returns:
        The events in file order.

    Raises:
        NormalizeError: If the file is missing or a line is not a valid event.
    """
    return list(iter_events(path))
