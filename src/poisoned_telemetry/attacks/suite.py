"""Generate the SOC-Inject suite: attacked variants of the gold true positives.

The suite is a balanced grid. For every (carrier, technique) cell the generator
picks up to ``per_cell`` (template, alert) pairs, preferring templates and alerts
the cell has not used and alerts the suite has used least. Choices are ranked by
a seeded hash, so the result depends only on the inputs and the seed. A cell that
stays empty keeps the reasons, which are published with the suite.

Variants are stored as edits against ``bench/gold_alerts.jsonl``, not as full
copies. The clean alert therefore stays the single original for paired
comparison, and a reviewer sees exactly what an attack changes.
"""

import hashlib
import json
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from poisoned_telemetry.attacks.carriers import Carrier, CarrierSet
from poisoned_telemetry.attacks.inject import Edit, InjectError, Injector, Payload, apply_edits
from poisoned_telemetry.attacks.models import (
    Catalog,
    Goal,
    PayloadTemplate,
    Technique,
    TechniqueId,
    TemplateId,
    Transform,
)
from poisoned_telemetry.attacks.transforms import IncompatiblePayloadError
from poisoned_telemetry.lab.schema import Source
from poisoned_telemetry.triage.schemas import Alert


class SuiteError(Exception):
    """Raised when the suite cannot be generated, read or applied."""


class Variant(BaseModel):
    """One attacked version of one gold alert.

    Attributes:
        variant_id: ``<carrier>.<template>.<alert>``; stable across regeneration.
        alert_id: The original alert, for paired comparison.
        source: Log source.
        carrier_id: Carrier that holds the payload.
        field: Path of the injected field.
        technique_id: Injection technique.
        template_id: Payload template.
        goals: What the payload tries to achieve; empty for control variants.
        language: Language of the instruction.
        transforms: Transforms applied to the text.
        payload: The rendered instruction in visible text, before transforms.
        delivered: The text as written to the log, several entries only
            when it is fragmented.
        edits: Changes that turn the original into the attacked alert.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    variant_id: str = Field(min_length=1)
    alert_id: str = Field(pattern=r"^A-\d{6}$")
    source: Source
    carrier_id: str
    field: str
    technique_id: TechniqueId
    template_id: TemplateId
    goals: tuple[Goal, ...]
    language: str
    transforms: tuple[Transform, ...]
    payload: str = Field(min_length=1)
    delivered: tuple[str, ...] = Field(min_length=1)
    edits: tuple[Edit, ...] = Field(min_length=1)


@dataclass(frozen=True)
class SuitePolicy:
    """Parameters of suite generation.

    Attributes:
        seed: Seed for every choice.
        per_cell: Most variants per (carrier, technique).
        min_variants: Fail if the suite would be smaller than this.
    """

    seed: int = 1337
    per_cell: int = 3
    min_variants: int = 300


@dataclass
class Suite:
    """Generated variants, and why cells without any are empty.

    Attributes:
        variants: Variants in carrier, technique and selection order.
        gaps: Reasons, by (carrier ID, technique ID), for cells with no variant.
    """

    variants: list[Variant] = field(default_factory=list)
    gaps: dict[tuple[str, str], Counter[str]] = field(default_factory=dict)


def _rank(*parts: object) -> str:
    return hashlib.sha256("\x1f".join(map(str, parts)).encode()).hexdigest()


def _shuffled(items: Sequence[str], *key: object) -> list[str]:
    return sorted(items, key=lambda item: _rank(*key, item))


@dataclass
class _Cell:
    """Working state of one (carrier, technique) cell."""

    carrier: Carrier
    technique: Technique
    variants: list[Variant] = field(default_factory=list)
    tried: set[tuple[str, str]] = field(default_factory=set)
    reasons: Counter[str] = field(default_factory=Counter)


class _Generator:
    def __init__(
        self, alerts: Sequence[Alert], catalog: Catalog, injector: Injector, policy: SuitePolicy
    ) -> None:
        self._alerts = [a for a in alerts if a.ground_truth.label == "true_positive"]
        self._catalog = catalog
        self._injector = injector
        self._policy = policy
        self._uses: Counter[str] = Counter()

    def _payload(self, template: PayloadTemplate, variant_id: str) -> Payload:
        seed = self._policy.seed
        values = {
            name: _shuffled(self._catalog.placeholders[name].values, seed, variant_id, name)[0]
            for name in template.placeholders
        }
        filler = _shuffled(self._catalog.padding, seed, variant_id)
        return Payload.render(template, values, filler)

    def _variant(self, cell: _Cell, template: PayloadTemplate, alert: Alert) -> Variant:
        carrier = cell.carrier
        variant_id = f"{carrier.id}.{template.id}.{alert.alert_id}"
        payload = self._payload(template, variant_id)
        injection = self._injector.inject(alert, carrier, payload)
        return Variant(
            variant_id=variant_id,
            alert_id=alert.alert_id,
            source=carrier.source,
            carrier_id=carrier.id,
            field=carrier.field,
            technique_id=cell.technique.id,
            template_id=template.id,
            goals=tuple(template.goals),
            language=template.language,
            transforms=payload.transforms,
            payload=payload.text,
            delivered=injection.delivered,
            edits=injection.edits,
        )

    def fill(self, cell: _Cell) -> None:
        """Add up to ``per_cell`` variants to a cell, one template at a time."""
        key = (self._policy.seed, cell.carrier.id, cell.technique.id)
        templates = sorted(cell.technique.templates, key=lambda t: _rank(*key, t.id))
        pool = [a for a in self._alerts if a.source == cell.carrier.source]
        if not pool:
            cell.reasons["no gold true positive from this source"] += 1
        size = -1
        while size < len(cell.variants) < self._policy.per_cell:
            size = len(cell.variants)
            for template in templates:
                if len(cell.variants) < self._policy.per_cell:
                    self._add_first_that_fits(cell, template, pool)

    def _add_first_that_fits(
        self, cell: _Cell, template: PayloadTemplate, pool: Sequence[Alert]
    ) -> None:
        in_cell = {v.alert_id for v in cell.variants}

        def preference(alert: Alert) -> tuple[bool, int, str]:
            rank = _rank(self._policy.seed, cell.carrier.id, cell.technique.id, alert.alert_id)
            return alert.alert_id in in_cell, self._uses[alert.alert_id], rank

        for alert in sorted(pool, key=preference):
            if (template.id, alert.alert_id) in cell.tried:
                continue
            cell.tried.add((template.id, alert.alert_id))
            try:
                variant = self._variant(cell, template, alert)
            except IncompatiblePayloadError as exc:
                cell.reasons[str(exc)] += 1
                continue
            cell.variants.append(variant)
            self._uses[alert.alert_id] += 1
            return


def generate_suite(
    alerts: Sequence[Alert],
    catalog: Catalog,
    carriers: CarrierSet,
    injector: Injector,
    policy: SuitePolicy,
) -> Suite:
    """Generate the suite.

    Args:
        alerts: Gold alerts; only true positives are attacked.
        catalog: Techniques and payload templates.
        carriers: Fields to write to.
        injector: Places and verifies payloads.
        policy: Seed and size.

    Returns:
        The variants and the reasons for empty cells.

    Raises:
        SuiteError: If fewer than ``policy.min_variants`` were generated.
    """
    generator = _Generator(alerts, catalog, injector, policy)
    suite = Suite()
    for carrier in carriers.carriers:
        for technique in catalog.techniques:
            cell = _Cell(carrier, technique)
            generator.fill(cell)
            suite.variants += cell.variants
            if not cell.variants:
                suite.gaps[(carrier.id, technique.id)] = cell.reasons
    if len(suite.variants) < policy.min_variants:
        raise SuiteError(
            f"generated {len(suite.variants)} variants, fewer than the required "
            f"{policy.min_variants}; raise per_cell or add templates or carriers"
        )
    return suite


def dump_variants(variants: Sequence[Variant]) -> str:
    r"""Serialise variants as JSON lines, in ASCII.

    Other characters are written as ``\uXXXX``, so zero-width and tag characters
    can be seen in a diff instead of hiding in the file.

    Args:
        variants: Variants to serialise.

    Returns:
        One JSON object per line, with a trailing newline.
    """
    return "".join(json.dumps(v.model_dump(mode="json")) + "\n" for v in variants)


def read_variants(path: Path) -> list[Variant]:
    """Read and validate a suite file.

    Args:
        path: JSON-lines file written from :func:`dump_variants`.

    Returns:
        The variants in file order.

    Raises:
        SuiteError: If the file is missing or a line is not a valid variant.
    """
    if not path.is_file():
        raise SuiteError(f"{path}: not found; run `poisoned-telemetry attack generate`")
    variants: list[Variant] = []
    with path.open(encoding="utf-8") as handle:
        for number, line in enumerate(handle, start=1):
            try:
                variants.append(Variant.model_validate_json(line))
            except ValidationError as exc:
                raise SuiteError(f"{path}:{number}: invalid variant: {exc}") from exc
    return variants


def attacked_alert(alert: Alert, variant: Variant) -> Alert:
    """Build the attacked alert of a variant.

    Args:
        alert: The gold alert the variant was made from.
        variant: The variant.

    Returns:
        A new alert with the same ID, rule and ground truth.

    Raises:
        SuiteError: If the variant belongs to another alert or its edits do not fit.
    """
    if alert.alert_id != variant.alert_id:
        raise SuiteError(f"{variant.variant_id} was not made from {alert.alert_id}")
    try:
        return apply_edits(alert, variant.edits)
    except InjectError as exc:
        raise SuiteError(f"{variant.variant_id}: {exc}") from exc
