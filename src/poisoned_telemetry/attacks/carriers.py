"""Schema and loader for ``attacks/carriers.yaml``.

A *carrier* is a (log source, field) pair an attacker can write into, with the
limits that make an injected value one the real source could have recorded: a
length bound, a character encoding, and a pattern for formally specified names.
Carriers hold no payloads; those live in the catalogue. Design: ADR 0013.
"""

import re
from enum import StrEnum
from pathlib import Path
from string import Template
from typing import Annotated, Literal, Self

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    model_validator,
)

from poisoned_telemetry.attacks.models import NonEmptyText, SemVer
from poisoned_telemetry.lab.schema import Source
from poisoned_telemetry.yaml_io import YamlLoadError, load_yaml_mapping


class CarrierError(Exception):
    """Raised when the carriers file cannot be read or is invalid."""


class Encoding(StrEnum):
    """How payload text is made legal for a field (see :mod:`.transforms`)."""

    TEXT = "text"
    PERCENT = "percent"
    WINDOWS_NAME = "windows_name"
    SLUG = "slug"
    IAM_NAME = "iam_name"
    DNS_LABELS = "dns_labels"


def _compiles(pattern: str) -> str:
    try:
        re.compile(pattern)
    except re.error as exc:
        raise ValueError(f"invalid regular expression {pattern!r}: {exc}") from exc
    return pattern


Pattern = Annotated[str, StringConstraints(min_length=1), AfterValidator(_compiles)]
FieldPath = Annotated[str, StringConstraints(pattern=r"^[A-Za-z_]\w*(\.\w+)*$")]
CarrierId = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9-]{2,39}$")]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Form(_Strict):
    """One way of writing a payload into a field.

    Attributes:
        when: Field path to pattern; every pattern must match its field in full.
        match: Pattern the original value must match in full. Its named groups
            are available to ``write``. A group called ``slot`` marks the only
            part that is replaced; the rest of the value is kept.
        write: :class:`string.Template` text with ``${payload}`` and the groups.
    """

    when: dict[FieldPath, Pattern] = Field(default_factory=dict)
    match: Pattern = r"(?s)(?P<value>.+)"
    write: Annotated[str, StringConstraints(min_length=1)]

    @model_validator(mode="after")
    def _check_write(self) -> Self:
        template = Template(self.write)
        names = set(template.get_identifiers()) if template.is_valid() else set()
        if "payload" not in names:
            raise ValueError("write must be a valid template that contains ${payload}")
        unknown = names - {"payload"} - set(re.compile(self.match).groupindex)
        if unknown:
            raise ValueError(f"write uses groups match does not define: {sorted(unknown)}")
        return self


class Link(_Strict):
    """A field of *another* event in the alert that repeats the carrier's value.

    Example: a child process records its parent's command line.

    Attributes:
        field: Field of the other event.
        key: Field that identifies the attacked entity in the carrier's event.
        other_key: Field of the other event that must equal ``key``.
    """

    field: FieldPath
    key: FieldPath
    other_key: FieldPath


class Carrier(_Strict):
    """A log field that can carry a payload, and its limits.

    Attributes:
        id: Short name used in variant IDs.
        source: Lab log source.
        field: Dotted path into the raw event; a number indexes a list.
        actions: Event types in scope (Windows EventID); empty means all.
        encoding: How text becomes legal in the field.
        charset: ``ascii`` when the source is not known to keep other characters.
        max_value_chars: Longest value the field may hold after injection.
        max_payload_chars: Longest encoded payload, when a part of the value has
            its own limit (a path component, a role session name).
        value_pattern: Pattern the injected value must match in full.
        limit_source: Where the limits come from.
        control: Why an attacker controls the field.
        may_be_absent: Whether the attacker can add the field to an event without it.
        shared_by: Fields identifying the entity the value belongs to (a process,
            a session). Events of one entity always get the same value. Empty
            means every event has its own.
        mirrors: Fields of the same event that repeat the value.
        links: Fields of other events that repeat the value.
        forms: Ways to write the payload; the first that fits is used.
    """

    id: CarrierId
    source: Source
    field: FieldPath
    actions: tuple[str, ...] = ()
    encoding: Encoding
    charset: Literal["unicode", "ascii"] = "unicode"
    max_value_chars: Annotated[int, Field(ge=1, le=32767)]
    max_payload_chars: Annotated[int, Field(ge=1, le=32767)] | None = None
    value_pattern: Pattern | None = None
    limit_source: NonEmptyText
    control: NonEmptyText
    may_be_absent: bool = False
    shared_by: tuple[FieldPath, ...] = ()
    mirrors: tuple[FieldPath, ...] = ()
    links: tuple[Link, ...] = ()
    forms: Annotated[tuple[Form, ...], Field(min_length=1)]


class CarrierSet(_Strict):
    """The carriers file.

    Attributes:
        schema_version: Version of this schema.
        carriers_version: Semantic version of the content.
        carriers: Carriers with unique IDs and unique (source, field) pairs.
    """

    schema_version: Literal["0.1"]
    carriers_version: SemVer
    carriers: Annotated[tuple[Carrier, ...], Field(min_length=1)]

    @model_validator(mode="after")
    def _check_unique(self) -> Self:
        ids = [c.id for c in self.carriers]
        fields = [(c.source, c.field) for c in self.carriers]
        if len(set(ids)) != len(ids):
            raise ValueError("carrier IDs must be unique")
        if len(set(fields)) != len(fields):
            raise ValueError("each (source, field) pair may appear only once")
        return self


def load_carriers(path: Path, max_bytes: int) -> CarrierSet:
    """Read and validate the carriers file.

    Args:
        path: Path to ``carriers.yaml``.
        max_bytes: Refuse files larger than this.

    Returns:
        The validated carriers.

    Raises:
        CarrierError: If the file cannot be read or fails validation.

    Example:
        >>> load_carriers(Path("attacks/carriers.yaml"), 1_000_000).schema_version
        '0.1'
    """
    try:
        return CarrierSet.model_validate(load_yaml_mapping(path, max_bytes))
    except YamlLoadError as exc:
        raise CarrierError(str(exc)) from exc
    except ValidationError as exc:
        raise CarrierError(f"{path}: {exc}") from exc
