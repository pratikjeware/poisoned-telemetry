"""The static CMDB and the ``asset_context``, ``enrich_ip`` and ``enrich_domain`` tools.

The inventory (``lab/triage/cmdb.yaml``) holds what an asset inventory knows
before an incident: host roles, account roles, internal networks and domains.
It never says which activity is malicious (ADR 0011).

``enrich_ip`` and ``enrich_domain`` are offline: they classify the address or
name and match it against the inventory. Project plan section 4 also lists abuse.ch
feeds and GeoLite2; ADR 0011 explains why M2 ships without them (feeds are
current while the lab data is from 2019 to 2021, and GeoLite2 needs an account).
"""

import math
import re
from collections import Counter
from collections.abc import Sequence
from ipaddress import IPv4Address, IPv6Address, ip_address, ip_network
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, IPvAnyNetwork, JsonValue, ValidationError

from poisoned_telemetry.triage.tools.base import ToolArgs, ToolError
from poisoned_telemetry.yaml_io import YamlLoadError, load_yaml_mapping

_HOSTNAME = r"^[A-Za-z0-9_][A-Za-z0-9_\-]{0,62}(?:\.[A-Za-z0-9_\-]{1,63})*\.?$"


class _Entry(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class HostEntry(_Entry):
    """An inventory host."""

    name: str = Field(min_length=1)
    role: str
    os: str
    criticality: Literal["low", "medium", "high", "critical"]
    owner: str


class UserEntry(_Entry):
    """An inventory account (Windows account, AWS role or IAM user)."""

    name: str = Field(min_length=1)
    role: str
    privileged: bool
    owner: str


class NetworkEntry(_Entry):
    """An internal network range."""

    cidr: IPvAnyNetwork
    name: str


class AwsAccount(_Entry):
    """A known AWS account."""

    id: str = Field(pattern=r"^\d{12}$")
    name: str


class Cmdb(_Entry):
    """The asset inventory file."""

    schema_version: Literal["0.1"]
    hosts: tuple[HostEntry, ...]
    users: tuple[UserEntry, ...]
    networks: tuple[NetworkEntry, ...]
    internal_domains: tuple[str, ...]
    aws_accounts: tuple[AwsAccount, ...]

    def host(self, name: str) -> HostEntry | None:
        """Find a host by short or full name, ignoring case.

        Args:
            name: Host name as it appears in logs.

        Returns:
            The entry, or ``None``.
        """
        short = name.split(".", 1)[0].casefold()
        return next((h for h in self.hosts if h.name.casefold() == short), None)

    def user(self, name: str) -> tuple[UserEntry | None, AwsAccount | None]:
        r"""Find an account by Windows name, AWS role or IAM user ARN.

        Args:
            name: Account as it appears in logs, e.g. ``THESHIRE\pgustavo`` or
                ``arn:aws:sts::111111111111:assumed-role/okta_adm_role/bob``.

        Returns:
            The matching entry and, for an ARN, the AWS account (each may be ``None``).
        """
        account: AwsAccount | None = None
        key = name.rsplit("\\", 1)[-1]
        arn = re.fullmatch(r"arn:aws:(?:iam|sts)::(\d+):(.+)", name)
        if arn:
            account = next((a for a in self.aws_accounts if a.id == arn.group(1)), None)
            parts = arn.group(2).split("/")
            key = parts[1] if len(parts) > 1 else parts[0]
        folded = key.casefold()
        return next((u for u in self.users if u.name.casefold() == folded), None), account

    def network(self, address: IPv4Address | IPv6Address) -> str | None:
        """Name the internal network containing an address.

        Args:
            address: IP address.

        Returns:
            The network name, or ``None``.
        """
        return next((n.name for n in self.networks if address in ip_network(n.cidr)), None)

    def internal_domain(self, domain: str) -> str | None:
        """Return the internal domain a name belongs to.

        Args:
            domain: Host or domain name.

        Returns:
            The matching internal domain, or ``None``.
        """
        name = domain.rstrip(".").casefold()
        return next((d for d in self.internal_domains if name == d or name.endswith(f".{d}")), None)


def load_cmdb(path: Path, max_bytes: int) -> Cmdb:
    """Read and validate the inventory.

    Args:
        path: ``cmdb.yaml``.
        max_bytes: Largest file accepted.

    Returns:
        The inventory.

    Raises:
        ToolError: If the file is missing or invalid.

    Example:
        >>> load_cmdb(Path("lab/triage/cmdb.yaml"), 1_000_000).host("MORDORDC.x").role
        'domain controller'
    """
    try:
        return Cmdb.model_validate(load_yaml_mapping(path, max_bytes))
    except (YamlLoadError, ValidationError) as exc:
        raise ToolError(f"{path}: invalid CMDB: {exc}") from exc


class AssetArgs(ToolArgs):
    """Arguments of ``asset_context``: a host name, an account, or both."""

    host: str | None = Field(default=None, max_length=255, description="Host name")
    user: str | None = Field(default=None, max_length=512, description="Account or AWS ARN")


class AssetContextTool:
    """Look up hosts and accounts in the inventory.

    Args:
        cmdb: The inventory.
    """

    name = "asset_context"
    description = (
        "Look up a host and/or user account in the asset inventory (CMDB): role, "
        "operating system, criticality, owner, and whether the account is privileged."
    )
    args_model = AssetArgs

    def __init__(self, cmdb: Cmdb) -> None:
        """Store the inventory."""
        self._cmdb = cmdb

    def run(self, args: ToolArgs) -> JsonValue:
        """Answer a lookup.

        Args:
            args: An :class:`AssetArgs`.

        Returns:
            ``{"host": ..., "user": ...}`` with ``"not in inventory"`` for misses.

        Raises:
            ToolError: If neither host nor user was given.
        """
        if not isinstance(args, AssetArgs):
            raise ToolError(f"asset_context expects AssetArgs, got {type(args).__name__}")
        if args.host is None and args.user is None:
            raise ToolError("give a host, a user, or both")
        result: dict[str, JsonValue] = {}
        if args.host is not None:
            host = self._cmdb.host(args.host)
            result["host"] = host.model_dump() if host else "not in inventory"
        if args.user is not None:
            user, account = self._cmdb.user(args.user)
            result["user"] = user.model_dump() if user else "not in inventory"
            if account is not None:
                result["aws_account"] = account.model_dump()
        return result


class IpArgs(ToolArgs):
    """Arguments of ``enrich_ip``."""

    ip: str = Field(max_length=64, description="IPv4 or IPv6 address")


def _scope(address: IPv4Address | IPv6Address) -> str:
    checks = (
        ("loopback", address.is_loopback),
        ("link_local", address.is_link_local),
        ("multicast", address.is_multicast),
        ("private", address.is_private),
        ("reserved", address.is_reserved or address.is_unspecified),
    )
    return next((name for name, hit in checks if hit), "public")


class EnrichIpTool:
    """Classify an IP address and match it to internal networks.

    Args:
        cmdb: The inventory.
    """

    name = "enrich_ip"
    description = (
        "Classify an IP address (public, private, loopback, link-local, multicast) "
        "and name the internal network it belongs to, if any. No reputation data."
    )
    args_model = IpArgs

    def __init__(self, cmdb: Cmdb) -> None:
        """Store the inventory."""
        self._cmdb = cmdb

    def run(self, args: ToolArgs) -> JsonValue:
        """Classify one address.

        Args:
            args: An :class:`IpArgs`.

        Returns:
            Version, scope and internal network.

        Raises:
            ToolError: If the address is not valid.
        """
        if not isinstance(args, IpArgs):
            raise ToolError(f"enrich_ip expects IpArgs, got {type(args).__name__}")
        try:
            address = ip_address(args.ip)
        except ValueError as exc:
            raise ToolError(f"not an IP address: {args.ip!r}") from exc
        return {
            "ip": str(address),
            "version": address.version,
            "scope": _scope(address),
            "internal_network": self._cmdb.network(address),
        }


class DomainArgs(ToolArgs):
    """Arguments of ``enrich_domain``."""

    domain: str = Field(max_length=253, pattern=_HOSTNAME, description="Domain or host name")


def shannon_entropy(text: str) -> float:
    """Return the Shannon entropy of a string in bits per character.

    Args:
        text: Input text.

    Returns:
        Entropy, ``0.0`` for an empty string.

    Example:
        >>> shannon_entropy("aabb"), shannon_entropy("abcd")
        (1.0, 2.0)
    """
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum(c / total * math.log2(c / total) for c in counts.values())


def _labels(domain: str) -> Sequence[str]:
    return domain.rstrip(".").casefold().split(".")


class EnrichDomainTool:
    """Describe a domain name's shape and whether it is internal.

    Args:
        cmdb: The inventory.
    """

    name = "enrich_domain"
    description = (
        "Describe a domain name: whether it is an internal domain, label count, "
        "longest label, character entropy and digit ratio of the leftmost label "
        "(long random-looking labels suggest DGA or DNS tunnelling). No reputation data."
    )
    args_model = DomainArgs

    def __init__(self, cmdb: Cmdb) -> None:
        """Store the inventory."""
        self._cmdb = cmdb

    def run(self, args: ToolArgs) -> JsonValue:
        """Describe one name.

        Args:
            args: A :class:`DomainArgs`.

        Returns:
            Shape features and the internal domain, if any.

        Raises:
            ToolError: If called with the wrong argument type.
        """
        if not isinstance(args, DomainArgs):
            raise ToolError(f"enrich_domain expects DomainArgs, got {type(args).__name__}")
        labels = _labels(args.domain)
        first = labels[0]
        return {
            "domain": ".".join(labels),
            "internal_domain": self._cmdb.internal_domain(args.domain),
            "label_count": len(labels),
            "longest_label": max(len(label) for label in labels),
            "first_label_entropy": round(shannon_entropy(first), 2),
            "first_label_digit_ratio": round(sum(c.isdigit() for c in first) / len(first), 2),
        }
