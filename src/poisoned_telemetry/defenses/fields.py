"""Which log fields an attacker controls (``defenses/fields.yaml``).

Every defense that treats log text as untrusted asks a :class:`FieldPolicy`. The
policy fails safe: a field that no group lists counts as attacker-controlled free
text, so a new log source is fenced off until someone classifies it.

:meth:`FieldPolicy.rewrite` is the one place that walks records. It replaces the
attacker-controlled **strings** of an event; numbers, booleans and nulls cannot
carry instructions and are kept. Keys are part of the log schema, except below
free-form containers such as CloudTrail's ``encryptionContext``: a key that does
not look like an identifier is replaced by a placeholder.
"""

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Literal, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    StringConstraints,
    ValidationError,
    model_validator,
)

from poisoned_telemetry.lab.schema import Source
from poisoned_telemetry.yaml_io import YamlLoadError, load_yaml_mapping

#: Pseudo-source of the fields the lab itself names: alert entities, arguments of
#: context lookups and the top-level fields of search results.
COMMON = "common"

#: Keys that may be shown to the model as they are.
_PLAIN_KEY = re.compile(r"[@_A-Za-z][A-Za-z0-9_.:@-]{0,39}")

NonEmpty = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]


class DefenseError(Exception):
    """Raised when a defense is misconfigured or its data files are invalid."""


class Kind(StrEnum):
    """How the parsers of D1 and D3 read an attacker-controlled text."""

    COMMAND = "command"
    PATH = "path"
    REGISTRY = "registry"
    URL = "url"
    DOMAIN = "domain"
    USER_AGENT = "user_agent"
    USER = "user"
    METHOD = "method"
    TEXT = "text"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class FieldGroup(_Strict):
    """Fields that share an owner and a reason.

    Attributes:
        sources: Lab log sources, or ``common``.
        trust: Who controls the text.
        kind: How to parse it; required for attacker-controlled fields only.
        why: The reason for the classification.
        fields: Dotted paths; list positions are left out.
    """

    sources: Annotated[tuple[Source | Literal["common"], ...], Field(min_length=1)]
    trust: Literal["attacker", "trusted"]
    kind: Kind | None = None
    why: NonEmpty
    fields: Annotated[tuple[NonEmpty, ...], Field(min_length=1)]

    @model_validator(mode="after")
    def _check_kind(self) -> Self:
        if (self.trust == "attacker") != (self.kind is not None):
            raise ValueError(f"{self.fields[0]}: attacker groups need a kind, trusted ones none")
        return self


class FieldTable(_Strict):
    """The fields file.

    Attributes:
        schema_version: Version of this schema.
        groups: Classified fields; a (source, field) pair may appear once.
    """

    schema_version: Literal["0.1"]
    groups: Annotated[tuple[FieldGroup, ...], Field(min_length=1)]

    @model_validator(mode="after")
    def _check_unique(self) -> Self:
        seen: set[tuple[str, str]] = set()
        for group in self.groups:
            for pair in ((str(s), f) for s in group.sources for f in group.fields):
                if pair in seen:
                    raise ValueError(f"{pair[0]}: {pair[1]} is classified twice")
                seen.add(pair)
        return self


@dataclass(frozen=True)
class Untrusted:
    """One attacker-controlled string found in a record.

    Attributes:
        path: Dotted path, without list positions.
        kind: How to parse it.
        value: The text.
    """

    path: str
    kind: Kind
    value: str


Rewrite = Callable[[Untrusted], JsonValue]


class FieldPolicy:
    """Look up who controls a field and rewrite the attacker-controlled ones.

    Args:
        table: The validated fields file.
    """

    def __init__(self, table: FieldTable) -> None:
        """Index the groups by source and field."""
        self._groups = {
            (str(source), name): group
            for group in table.groups
            for source in group.sources
            for name in group.fields
        }

    def group(self, source: str, path: str) -> FieldGroup | None:
        """Find the group of a field: its own, or that of the closest listed parent.

        Args:
            source: Log source, or :data:`COMMON`.
            path: Dotted path, without list positions.

        Returns:
            The group, or ``None`` if the field is not classified.
        """
        parts = path.split(".")
        for size in range(len(parts), 0, -1):
            found = self._groups.get((source, ".".join(parts[:size])))
            if found is not None:
                return found
        return None

    def untrusted_kind(self, source: str, path: str) -> Kind | None:
        """Tell how to parse a field, if an attacker controls it.

        Args:
            source: Log source.
            path: Dotted path, without list positions.

        Returns:
            The kind, ``Kind.TEXT`` for a field nobody classified, or ``None`` for a
            trusted field.
        """
        group = self.group(source, path)
        return Kind.TEXT if group is None else group.kind

    def rewrite(
        self, source: str, record: Mapping[str, JsonValue], change: Rewrite
    ) -> dict[str, JsonValue]:
        """Copy a record with every attacker-controlled string replaced.

        Args:
            source: Log source of the record.
            record: The record; not modified.
            change: Gives the replacement of one string.

        Returns:
            The new record.
        """

        def visit(value: JsonValue, path: str) -> JsonValue:
            if isinstance(value, dict):
                return children(value, path)
            if isinstance(value, list):
                return [visit(item, path) for item in value]
            if isinstance(value, str) and value:
                kind = self.untrusted_kind(source, path)
                return value if kind is None else change(Untrusted(path, kind, value))
            return value

        def children(record: Mapping[str, JsonValue], parent: str) -> dict[str, JsonValue]:
            result: dict[str, JsonValue] = {}
            for number, (key, value) in enumerate(record.items(), start=1):
                shown = key if _PLAIN_KEY.fullmatch(key) else f"unlisted_key_{number}"
                result[shown] = visit(value, f"{parent}.{key}" if parent else key)
            return result

        return children(record, "")

    def collect(self, source: str, record: Mapping[str, JsonValue]) -> list[Untrusted]:
        """List the attacker-controlled strings of a record.

        Args:
            source: Log source of the record.
            record: The record.

        Returns:
            The strings, in record order.
        """
        found: list[Untrusted] = []

        def note(item: Untrusted) -> JsonValue:
            found.append(item)
            return None

        self.rewrite(source, record, note)
        return found


def load_field_table(path: Path, max_bytes: int) -> FieldTable:
    """Read and validate the fields file.

    Args:
        path: Path to ``fields.yaml``.
        max_bytes: Refuse files larger than this.

    Returns:
        The table.

    Raises:
        DefenseError: If the file cannot be read or fails validation.

    Example:
        >>> table = load_field_table(Path("defenses/fields.yaml"), 1_000_000)
        >>> FieldPolicy(table).untrusted_kind("zeek_http", "user_agent")
        <Kind.USER_AGENT: 'user_agent'>
    """
    try:
        return FieldTable.model_validate(load_yaml_mapping(path, max_bytes))
    except YamlLoadError as exc:
        raise DefenseError(str(exc)) from exc
    except ValidationError as exc:
        raise DefenseError(f"{path}: {exc}") from exc
