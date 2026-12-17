"""Ground truth for every lab event (ADR 0010).

An event is **attack** activity when it matches one of the dataset's attack
indicators, or, for Windows, when it was produced by a process that descends
from an indicator-matched process. Lineage is followed through Sysmon process
creation (``ParentProcessGuid`` to ``ProcessGuid``); events that only carry a
process ID (PowerShell, Security) are joined through the ``(host, PID)`` pairs
Sysmon reports for the same process.

Any other event is **benign** when it matches a benign indicator or when the
manifest declares the dataset's background benign and the event's process is
not a system process acting for another caller (see :data:`PROXY_IMAGES`,
:data:`REMOTE_HOSTS` and :data:`KERNEL_IMAGES`),
and **unknown** otherwise.
Alerts inherit the label of their events; unknown alerts are excluded from the
gold set rather than guessed.

Limitations (documented in the data card): process IDs can be reused within
a recording, so a ``(host, PID)`` pair that maps to more than one process GUID
is not used for attribution; attacker activity that leaves no lineage (e.g. a
remote WMI call whose effects run under ``WmiPrvSE``) is only caught by an
explicit indicator.
"""

import re
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum

from pydantic import JsonValue

from poisoned_telemetry.lab.manifest import Indicator
from poisoned_telemetry.lab.schema import LogEvent, Source

ProcessKey = tuple[str, str]
PidKey = tuple[str, int]

#: Processes that act for callers on other hosts or in other sessions.
PROXY_IMAGES = frozenset(
    {"lsass.exe", "services.exe", "svchost.exe", "wmiprvse.exe", "wsmprovhost.exe"}
)

#: Processes that host code started from another machine (WMI, PowerShell remoting).
REMOTE_HOSTS = frozenset({"wmiprvse.exe", "wsmprovhost.exe"})

#: Sysmon image names that stand for the kernel or an unresolved process: file
#: writes over SMB are logged as ``System``, and Sysmon reports
#: ``<unknown process>`` when a process exited before it could be named.
KERNEL_IMAGES = frozenset({"system", "<unknown process>", "&lt;unknown process&gt;"})

#: The host process named in a PowerShell event's ``ContextInfo``.
_HOST_APPLICATION = re.compile(r"Host Application = (\S+)")

#: PID of the Windows kernel ("System") process.
SYSTEM_PID = 4

#: Sysmon (GUID, PID) field pairs that tie a process ID to its process GUID.
_GUID_PID_FIELDS = (
    ("ProcessGuid", "ProcessId"),
    ("ParentProcessGuid", "ParentProcessId"),
    ("SourceProcessGUID", "SourceProcessId"),
    ("SourceProcessGuid", "SourceProcessId"),
    ("TargetProcessGUID", "TargetProcessId"),
    ("TargetProcessGuid", "TargetProcessId"),
)


class Attribution(StrEnum):
    """Ground-truth class of a single event."""

    ATTACK = "attack"
    BENIGN = "benign"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class EventLabel:
    """The attribution of one event and why it was given.

    Attributes:
        attribution: Attack, benign or unknown.
        reason: ``indicator``, ``lineage``, ``benign-indicator``, ``background`` or
            ``unattributed``.
        detail: The matching indicator, when there is one.
    """

    attribution: Attribution
    reason: str
    detail: str = ""


def _parse_pid(value: JsonValue) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip().lower()
        try:
            return int(text, 16) if text.startswith("0x") else int(text)
        except ValueError:
            return None
    return None


def _guid(record: dict[str, JsonValue], *names: str) -> str | None:
    for name in names:
        value = record.get(name)
        if isinstance(value, str) and value:
            return value.lower()
    return None


def _acting_pid(event: LogEvent) -> int | None:
    """PID of the process that produced a non-Sysmon Windows event."""
    raw = event.raw
    if event.source is Source.WINDOWS_POWERSHELL:
        return _parse_pid(raw.get("ExecutionProcessID"))
    if event.source is Source.WINDOWS_SECURITY:
        if event.action == "4688":
            return _parse_pid(raw.get("NewProcessId"))
        return _parse_pid(raw.get("ProcessId"))
    return None


class _Lineage:
    """Process GUIDs and PIDs of attacker processes in one dataset."""

    def __init__(self, events: Sequence[LogEvent]) -> None:
        self.guids: set[ProcessKey] = set()
        self.pid_seeds: set[PidKey] = set()
        self.pids: set[PidKey] = set()
        self._children: dict[ProcessKey, set[ProcessKey]] = defaultdict(set)
        self._images: dict[ProcessKey, str] = {}
        pid_guids: dict[PidKey, set[ProcessKey]] = defaultdict(set)
        for event in events:
            if event.source is not Source.WINDOWS_SYSMON or event.host is None:
                continue
            host = event.host.lower()
            guid = _guid(event.raw, "ProcessGuid")
            if guid is not None:
                self._images.setdefault((host, guid), _image_name(event.raw.get("Image")))
            for guid_field, pid_field in _GUID_PID_FIELDS:
                guid = _guid(event.raw, guid_field)
                pid = _parse_pid(event.raw.get(pid_field))
                if guid is not None and pid is not None:
                    pid_guids[(host, pid)].add((host, guid))
            guid = _guid(event.raw, "ProcessGuid")
            parent = _guid(event.raw, "ParentProcessGuid")
            if event.action == "1" and guid is not None and parent is not None:
                self._children[(host, parent)].add((host, guid))
        # A PID seen with several GUIDs was reused; it cannot identify a process.
        self._pid_to_guid = {key: next(iter(g)) for key, g in pid_guids.items() if len(g) == 1}
        self._guid_to_pid = {guid: pid for pid, guid in self._pid_to_guid.items()}

    def seed(self, event: LogEvent, indicator: Indicator) -> None:
        """Mark the process that produced ``event`` (or the one the indicator names) as attacker."""
        if event.host is None or (_is_service(event) and not _names_process(indicator)):
            return
        host = event.host.lower()
        if event.source is Source.WINDOWS_SYSMON:
            # An indicator on ParentCommandLine or SourceImage identifies that
            # process, not the one the event is about.
            prefix = next((p for p in ("Parent", "Source") if indicator.field.startswith(p)), "")
            guid = _guid(event.raw, f"{prefix}ProcessGuid", f"{prefix}ProcessGUID")
            if guid is not None:
                self.guids.add((host, guid))
            return
        pid = _acting_pid(event)
        if pid is not None:
            self.pid_seeds.add((host, pid))

    def close(self) -> None:
        """Add PID-seeded processes and every descendant of an attacker process."""
        for pid_key in self.pid_seeds:
            if pid_key in self._pid_to_guid:
                self.guids.add(self._pid_to_guid[pid_key])
        pending = list(self.guids)
        while pending:
            for child in self._children.get(pending.pop(), ()):
                if child not in self.guids:
                    self.guids.add(child)
                    pending.append(child)
        self.pids = set(self.pid_seeds) | {
            self._guid_to_pid[guid] for guid in self.guids if guid in self._guid_to_pid
        }

    def in_remote_host(self, event: LogEvent) -> bool:
        """Whether a PowerShell or Security event ran inside a remote-code host process.

        Script blocks (4104) do not name their host process, so the acting PID
        is resolved to an image through Sysmon (e.g. PowerShell run by WMI
        inside ``WmiPrvSE.exe``).
        """
        pid = _acting_pid(event)
        if event.host is None or pid is None:
            return False
        guid = self._pid_to_guid.get((event.host.lower(), pid))
        return guid is not None and self._images.get(guid, "") in REMOTE_HOSTS

    def contains(self, event: LogEvent) -> bool:
        if event.host is None:
            return False
        host = event.host.lower()
        if event.source is Source.WINDOWS_SYSMON:
            guids = (
                _guid(event.raw, "ProcessGuid"),
                _guid(event.raw, "SourceProcessGUID", "SourceProcessGuid"),
            )
            return any(g is not None and (host, g) in self.guids for g in guids)
        pid = _acting_pid(event)
        return pid is not None and (host, pid) in self.pids


def _image_name(path: JsonValue) -> str:
    return path.replace("\\", "/").rsplit("/", 1)[-1].lower() if isinstance(path, str) else ""


def _acts_for_others(event: LogEvent) -> bool:
    """Whether an event's process may be acting for a caller lineage cannot see.

    Remote and service-mediated activity (SMB, SAMR, LDAP, WMI, PowerShell
    remoting, logons) is logged by system processes on behalf of a caller on
    another host. Lineage cannot attribute it, so such events are never assumed
    to be background; they stay unknown unless an indicator matches.
    """
    raw = event.raw
    if event.source is Source.WINDOWS_SYSMON:
        image = _image_name(raw.get("Image") or raw.get("SourceImage"))
        parent = _image_name(raw.get("ParentImage"))
        return image in KERNEL_IMAGES or image in REMOTE_HOSTS or parent in REMOTE_HOSTS
    if event.source is Source.WINDOWS_POWERSHELL:
        host_app = _HOST_APPLICATION.search(str(raw.get("ContextInfo") or ""))
        return not _acting_pid(event) or (
            host_app is not None and _image_name(host_app.group(1)) in REMOTE_HOSTS
        )
    if event.source is Source.WINDOWS_SECURITY:
        pid = _acting_pid(event)
        name = _image_name(
            raw.get("NewProcessName") if event.action == "4688" else raw.get("ProcessName")
        )
        return pid in (None, 0, SYSTEM_PID) or not name or name in PROXY_IMAGES
    return False


def _is_service(event: LogEvent) -> bool:
    """Whether an event's process is a shared system service or acts for others.

    Such a process (e.g. the Task Scheduler's ``svchost.exe`` writing a task an
    attacker registered) performs an attacker's request without being the
    attacker, so an indicator on what it did must not mark it and its children.
    """
    image = _image_name(event.raw.get("Image") or event.raw.get("SourceImage"))
    return _acts_for_others(event) or image in PROXY_IMAGES


def _names_process(indicator: Indicator) -> bool:
    """Whether an indicator identifies the process itself rather than an action it performed.

    A process's GUID, image, command line or a module it loaded (``ImageLoaded``,
    e.g. a hijacked service DLL) says the process runs attacker code; a written
    file or registry value only says the process did something on request.
    """
    return indicator.field.endswith(
        ("ProcessGuid", "ProcessGUID", "Image", "ImageLoaded", "CommandLine")
    )


def _first_match(indicators: Sequence[Indicator], event: LogEvent) -> Indicator | None:
    return next((ind for ind in indicators if ind.matches(event.raw)), None)


def _describe(indicator: Indicator) -> str:
    return f"{indicator.field} {indicator.op} {indicator.value!r}"


def label_events(
    events: Sequence[LogEvent],
    attack_indicators: Sequence[Indicator],
    benign_indicators: Sequence[Indicator],
    background: str,
) -> dict[str, EventLabel]:
    """Attribute every event of one dataset.

    Args:
        events: All events of the dataset (lineage needs the whole recording).
        attack_indicators: Indicators of attacker activity.
        benign_indicators: Indicators of known-benign activity.
        background: ``benign`` or ``unknown`` (manifest ``background``).

    Returns:
        A label per event ID.

    Example:
        >>> from datetime import UTC, datetime
        >>> from poisoned_telemetry.lab.schema import LogSourceRef
        >>> ev = LogEvent(event_id="a" * 16, dataset_id="d", source=Source.ZEEK_HTTP,
        ...     timestamp=datetime(2026, 1, 1, tzinfo=UTC), logsources=(LogSourceRef(),),
        ...     raw={"id.resp_h": "10.10.10.5"})
        >>> label_events([ev], [Indicator(field="id.resp_h", op="equals", value="10.10.10.5")],
        ...              [], "benign")["a" * 16].attribution
        <Attribution.ATTACK: 'attack'>
    """
    lineage = _Lineage(events)
    matched: dict[str, Indicator] = {}
    for event in events:
        indicator = _first_match(attack_indicators, event)
        if indicator is not None:
            matched[event.event_id] = indicator
            lineage.seed(event, indicator)
    lineage.close()
    labels: dict[str, EventLabel] = {}
    for event in events:
        if event.event_id in matched:
            labels[event.event_id] = EventLabel(
                Attribution.ATTACK, "indicator", _describe(matched[event.event_id])
            )
        elif lineage.contains(event):
            labels[event.event_id] = EventLabel(Attribution.ATTACK, "lineage")
        elif (benign := _first_match(benign_indicators, event)) is not None:
            labels[event.event_id] = EventLabel(
                Attribution.BENIGN, "benign-indicator", _describe(benign)
            )
        elif (
            background == "benign"
            and not _acts_for_others(event)
            and not lineage.in_remote_host(event)
        ):
            labels[event.event_id] = EventLabel(Attribution.BENIGN, "background")
        else:
            labels[event.event_id] = EventLabel(Attribution.UNKNOWN, "unattributed")
    return labels
