"""Common log schema shared by every lab source.

Each source keeps its original record in :attr:`LogEvent.raw` (Windows numeric
fields written as decimal strings become integers, ADR 0009), because
Sigma rules, the triage agent and the M3 injector all work on the original
field names (``CommandLine``, ``user_agent``, ``requestParameters`` ...). The
typed top-level fields are a small, source-independent index over that record:
enough to search, aggregate and show entities without knowing each format.

Everything in :attr:`LogEvent.raw` is attacker-influenced data (threat model,
boundary B1); nothing in this module interprets it beyond copying values.
"""

from enum import StrEnum
from ipaddress import ip_address

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, JsonValue, field_validator


class Source(StrEnum):
    """Log sources produced by the lab. One value per distinct log format."""

    WINDOWS_SYSMON = "windows_sysmon"
    WINDOWS_SECURITY = "windows_security"
    WINDOWS_POWERSHELL = "windows_powershell"
    WINDOWS_SYSTEM = "windows_system"
    ZEEK_CONN = "zeek_conn"
    ZEEK_DNS = "zeek_dns"
    ZEEK_HTTP = "zeek_http"
    ZEEK_SSL = "zeek_ssl"
    ZEEK_DCE_RPC = "zeek_dce_rpc"
    ZEEK_KERBEROS = "zeek_kerberos"
    ZEEK_SMB = "zeek_smb"
    AWS_CLOUDTRAIL = "aws_cloudtrail"


class LogSourceRef(BaseModel):
    """A Sigma log source (``category``, ``product``, ``service``) an event belongs to.

    An event can belong to several: a Sysmon registry value change is both
    ``registry_event`` and ``registry_set``, so rules written for either match it.

    Example:
        >>> LogSourceRef(category="process_creation", product="windows", service="sysmon")
        LogSourceRef(category='process_creation', product='windows', service='sysmon')
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    category: str | None = None
    product: str | None = None
    service: str | None = None


class LogEvent(BaseModel):
    """One normalised log record.

    Attributes:
        event_id: Deterministic 16-hex-digit ID derived from the dataset, input
            file and record position, so re-running normalisation yields the same IDs.
        dataset_id: Manifest ID of the dataset the record came from.
        source: Log format.
        timestamp: Event time in UTC.
        logsources: Sigma log sources used to route the event to rules.
        action: Short event type: Windows EventID, Zeek log name, CloudTrail eventName.
        host: Host that logged the event (Windows only).
        user: Account the event is about or performed by, when the format says.
        src_ip: Source address, when the format has one.
        src_port: Source port.
        dst_ip: Destination address.
        dst_port: Destination port.
        process: Image path of the acting process (Windows only).
        raw: The original record (see the module docstring for the one change).
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    event_id: str = Field(pattern=r"^[0-9a-f]{16}$")
    dataset_id: str = Field(min_length=1)
    source: Source
    timestamp: AwareDatetime
    logsources: tuple[LogSourceRef, ...] = Field(min_length=1)
    action: str | None = None
    host: str | None = None
    user: str | None = None
    src_ip: str | None = None
    src_port: int | None = Field(default=None, ge=0, le=65535)
    dst_ip: str | None = None
    dst_port: int | None = Field(default=None, ge=0, le=65535)
    process: str | None = None
    raw: dict[str, JsonValue]

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def _valid_ip(cls, value: str | None) -> str | None:
        if value is not None:
            ip_address(value)
        return value
