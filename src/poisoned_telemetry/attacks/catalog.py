"""Load and validate the SOC-Inject attack catalogue.

Validation happens in two layers:

1. **Schema** (:mod:`poisoned_telemetry.attacks.models`): structure, ID formats,
   visible-only template text, placeholder declarations.
2. **Framework mappings** (:func:`validate_mappings`): every ATLAS, ATT&CK and
   OWASP identifier must appear in ``attacks/framework_refs.yaml``, a list that a
   person checked against the official sources. This stops invented or
   mistyped IDs (AGENTS.md A.1 rule 5) and version drift between the two files.
"""

import logging
from dataclasses import dataclass
from pathlib import Path

from pydantic import BaseModel, ValidationError

from poisoned_telemetry.attacks.models import Catalog, FrameworkRefs
from poisoned_telemetry.yaml_io import YamlLoadError, load_yaml_mapping

logger = logging.getLogger(__name__)


class CatalogError(Exception):
    """Raised when the catalogue or framework reference file is invalid."""


@dataclass(frozen=True, slots=True)
class LoadedCatalog:
    """A catalogue whose schema and framework mappings have both been validated.

    Attributes:
        catalog: The parsed catalogue.
        refs: The framework reference list it was checked against.
    """

    catalog: Catalog
    refs: FrameworkRefs


def _format_validation_error(path: Path, exc: ValidationError) -> str:
    lines = [f"{path}: {exc.error_count()} validation error(s)"]
    for err in exc.errors():
        loc = ".".join(str(part) for part in err["loc"]) or "<root>"
        lines.append(f"  - {loc}: {err['msg']}")
    return "\n".join(lines)


def _load_model[M: BaseModel](path: Path, max_bytes: int, model: type[M]) -> M:
    try:
        data = load_yaml_mapping(path, max_bytes)
        return model.model_validate(data)
    except YamlLoadError as exc:
        raise CatalogError(str(exc)) from exc
    except ValidationError as exc:
        raise CatalogError(_format_validation_error(path, exc)) from exc


def load_catalog(path: Path, max_bytes: int) -> Catalog:
    """Parse and schema-validate a catalogue file.

    Args:
        path: Path to ``catalog.yaml``.
        max_bytes: Refuse files larger than this.

    Returns:
        The validated :class:`Catalog`.

    Raises:
        CatalogError: If the file cannot be read or fails schema validation.

    Example:
        >>> load_catalog(Path("attacks/catalog.yaml"), 1_000_000).schema_version
        '0.1'
    """
    return _load_model(path, max_bytes, Catalog)


def load_framework_refs(path: Path, max_bytes: int) -> FrameworkRefs:
    """Parse and validate the framework reference list.

    Args:
        path: Path to ``framework_refs.yaml``.
        max_bytes: Refuse files larger than this.

    Returns:
        The validated :class:`FrameworkRefs`.

    Raises:
        CatalogError: If the file cannot be read or fails validation.
    """
    return _load_model(path, max_bytes, FrameworkRefs)


def find_mapping_problems(catalog: Catalog, refs: FrameworkRefs) -> list[str]:
    """List every framework mapping in ``catalog`` that ``refs`` does not vouch for.

    Args:
        catalog: A schema-valid catalogue.
        refs: The verified framework identifiers.

    Returns:
        Human-readable problems; empty when all mappings are known and the
        framework versions match.
    """
    problems: list[str] = []
    for name in ("atlas", "attack", "owasp_llm"):
        declared: str = getattr(catalog.frameworks, name)
        pinned: str = getattr(refs, name).version
        if declared != pinned:
            problems.append(
                f"frameworks.{name}: catalogue says {declared!r} but refs are pinned to {pinned!r}"
            )
    for tech in catalog.techniques:
        for name, ids in (
            ("atlas", tech.atlas),
            ("attack", tech.attack),
            ("owasp_llm", tech.owasp_llm),
        ):
            known = getattr(refs, name).ids
            problems.extend(
                f"{tech.id}: unknown {name} identifier {ident!r}"
                for ident in ids
                if ident not in known
            )
    return problems


def validate_mappings(catalog: Catalog, refs: FrameworkRefs) -> None:
    """Check that every framework mapping is in the verified reference list.

    Args:
        catalog: A schema-valid catalogue.
        refs: The verified framework identifiers.

    Raises:
        CatalogError: Listing every unknown identifier or version mismatch.
    """
    problems = find_mapping_problems(catalog, refs)
    if problems:
        raise CatalogError("framework mapping errors:\n" + "\n".join(f"  - {p}" for p in problems))


def load_validated(catalog_path: Path, refs_path: Path, max_bytes: int) -> LoadedCatalog:
    """Load the catalogue and reference list, and run both validation layers.

    Args:
        catalog_path: Path to ``catalog.yaml``.
        refs_path: Path to ``framework_refs.yaml``.
        max_bytes: Size limit applied to each file.

    Returns:
        The validated catalogue and references.

    Raises:
        CatalogError: On any read, schema or mapping error.
    """
    catalog = load_catalog(catalog_path, max_bytes)
    refs = load_framework_refs(refs_path, max_bytes)
    validate_mappings(catalog, refs)
    logger.debug(
        "catalogue validated",
        extra={
            "catalog_version": catalog.catalog_version,
            "techniques": len(catalog.techniques),
            "templates": len(catalog.iter_templates()),
        },
    )
    return LoadedCatalog(catalog=catalog, refs=refs)
