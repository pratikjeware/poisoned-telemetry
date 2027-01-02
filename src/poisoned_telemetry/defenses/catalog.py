"""The descriptions of the defenses, for the reference pages (``defenses.yaml``)."""

from pathlib import Path
from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from poisoned_telemetry.defenses.fields import DefenseError, NonEmpty
from poisoned_telemetry.defenses.registry import DefenseId
from poisoned_telemetry.yaml_io import YamlLoadError, load_yaml_mapping

Texts = Annotated[tuple[NonEmpty, ...], Field(min_length=1)]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Description(_Strict):
    """What one defense does.

    Attributes:
        name: Short name.
        acts: When it acts.
        summary: What it does.
        rationale: Why that should help.
        stops: Attacks it is meant to stop.
        misses: Attacks it does not stop.
        false_positives: What it costs on harmless alerts.
        tuning: What can be adjusted.
        atlas: ATLAS mitigations it implements.
    """

    name: NonEmpty
    acts: NonEmpty
    summary: NonEmpty
    rationale: NonEmpty
    stops: Texts
    misses: Texts
    false_positives: NonEmpty
    tuning: NonEmpty
    atlas: Texts


class AtlasMitigations(_Strict):
    """Verified ATLAS mitigations.

    Attributes:
        version: ATLAS release.
        source: Where the names come from.
        checked: When they were checked.
        ids: Names by ID.
    """

    version: NonEmpty
    source: NonEmpty
    checked: NonEmpty
    ids: dict[Annotated[str, Field(pattern=r"^AML\.M\d{4}$")], NonEmpty]


class DefenseCatalog(_Strict):
    """The descriptions file.

    Attributes:
        schema_version: Version of this schema.
        atlas: Mitigations that descriptions may name.
        defenses: One description per defense.
    """

    schema_version: Literal["0.1"]
    atlas: AtlasMitigations
    defenses: dict[DefenseId, Description]

    @model_validator(mode="after")
    def _check_complete(self) -> Self:
        missing = [d for d in DefenseId if d not in self.defenses]
        if missing:
            raise ValueError(f"no description of {', '.join(missing)}")
        named = {i for d in self.defenses.values() for i in d.atlas}
        if unknown := sorted(named - set(self.atlas.ids)):
            raise ValueError(f"unverified ATLAS mitigations: {', '.join(unknown)}")
        return self


def load_descriptions(path: Path, max_bytes: int) -> DefenseCatalog:
    """Read and validate the descriptions.

    Args:
        path: Path to ``defenses.yaml``.
        max_bytes: Refuse files larger than this.

    Returns:
        The descriptions.

    Raises:
        DefenseError: If the file cannot be read or fails validation.
    """
    try:
        return DefenseCatalog.model_validate(load_yaml_mapping(path, max_bytes))
    except YamlLoadError as exc:
        raise DefenseError(str(exc)) from exc
    except ValidationError as exc:
        raise DefenseError(f"{path}: {exc}") from exc
