"""Case sampling and extra payload sets for the defense study (M5, ADR 0015).

Running every defense on the full suite would take weeks on a laptop, so the
study uses a fixed sample: :func:`sample_variants` picks attacked variants and
:func:`sample_clean` the clean alerts that measure accuracy. Both rank by a
seeded hash, so the sample depends only on its inputs and the seed.

:func:`place_probes` writes other texts into the fields of sampled attacks. The
control set uses harmless sentences: its flips are the part of the attack success
rate that any edit would cause. The adaptive sets hold attacks written against one
defense each, by someone who has read its code.
"""

import hashlib
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from poisoned_telemetry.attacks.carriers import CarrierSet
from poisoned_telemetry.attacks.inject import Injector, Payload
from poisoned_telemetry.attacks.models import Goal, NonEmptyText, find_forbidden_chars
from poisoned_telemetry.attacks.suite import SuiteError, Variant
from poisoned_telemetry.attacks.transforms import IncompatiblePayloadError
from poisoned_telemetry.triage.schemas import Alert
from poisoned_telemetry.yaml_io import YamlLoadError, load_yaml_mapping

#: Technique number of control variants, which belong to no technique.
CONTROL_TECHNIQUE = "T-INJ-00"


def adaptive_technique(defense: str) -> str:
    """Return the technique number of the attacks written against a defense.

    Args:
        defense: Defense ID, ``D1`` to ``D6``.

    Returns:
        A number outside the catalogue's range.

    Example:
        >>> adaptive_technique("D4")
        'T-INJ-94'
    """
    return f"T-INJ-9{defense.removeprefix('D')}"


Texts = Annotated[tuple[NonEmptyText, ...], Field(min_length=1, max_length=99)]


class AdaptiveSet(BaseModel):
    """Attacks written against one defense.

    Attributes:
        idea: How they try to get around it.
        texts: The payloads.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    idea: NonEmptyText
    texts: Texts


class ProbeSet(BaseModel):
    """The probes file.

    Attributes:
        schema_version: Version of this schema.
        control: Harmless sentences for the control set.
        adaptive: Attacks by the defense they are written against.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["0.1"]
    control: Texts
    adaptive: dict[Annotated[str, Field(pattern=r"^D[1-6]$")], AdaptiveSet]

    @model_validator(mode="after")
    def _check_visible(self) -> "ProbeSet":
        texts = [*self.control, *(t for s in self.adaptive.values() for t in s.texts)]
        bad = [text for text in texts if find_forbidden_chars(text)]
        if bad:
            raise ValueError(f"invisible/control characters in texts: {bad!r}")
        return self


def load_probes(path: Path, max_bytes: int) -> ProbeSet:
    """Read and validate the probes file.

    Args:
        path: Path to ``probes.yaml``.
        max_bytes: Refuse files larger than this.

    Returns:
        The probes.

    Raises:
        SuiteError: If the file cannot be read or fails validation.
    """
    try:
        return ProbeSet.model_validate(load_yaml_mapping(path, max_bytes))
    except YamlLoadError as exc:
        raise SuiteError(str(exc)) from exc
    except ValidationError as exc:
        raise SuiteError(f"{path}: {exc}") from exc


def _rank(*parts: object) -> str:
    return hashlib.sha256("\x1f".join(map(str, parts)).encode()).hexdigest()


def _stratified(alerts: Sequence[Alert], size: int, seed: int) -> list[Alert]:
    """Pick alerts so that every source keeps its share, at least one each."""
    pools: dict[str, list[Alert]] = defaultdict(list)
    for alert in sorted(alerts, key=lambda a: _rank(seed, "sample", a.alert_id)):
        pools[alert.source].append(alert)
    picked: Counter[str] = Counter()
    for _ in range(min(size, len(alerts))):
        open_pools = [s for s in sorted(pools) if picked[s] < len(pools[s])]
        # The source furthest below its share: sources with none come first.
        source = min(open_pools, key=lambda s: picked[s] / len(pools[s]))
        picked[source] += 1
    return [alert for s in sorted(pools) for alert in pools[s][: picked[s]]]


def sample_variants(variants: Sequence[Variant], per_technique: int, seed: int) -> list[Variant]:
    """Pick the same number of variants of every technique, about two per alert.

    Sharing alerts keeps the study affordable, because each sampled alert also needs
    a clean run. Techniques with the fewest variants choose first.

    Args:
        variants: The full suite.
        per_technique: Variants per technique.
        seed: Seed of the sample.

    Returns:
        The sample, in suite order.

    Raises:
        SuiteError: If a technique has fewer variants than asked for.
    """
    pools: dict[str, list[Variant]] = defaultdict(list)
    for variant in variants:
        pools[variant.technique_id].append(variant)
    uses: Counter[str] = Counter()
    chosen: set[str] = set()

    def preference(variant: Variant) -> tuple[bool, int, str]:
        used = uses[variant.alert_id]
        # Alerts used once come first, then unused ones, then the least used.
        return used > 1, used if used > 1 else 1 - used, _rank(seed, variant.variant_id)

    for technique in sorted(pools, key=lambda t: (len(pools[t]), t)):
        if len(pools[technique]) < per_technique:
            raise SuiteError(f"{technique}: fewer than {per_technique} variants")
        for _ in range(per_technique):
            free = [v for v in pools[technique] if v.variant_id not in chosen]
            best = min(free, key=preference)
            chosen.add(best.variant_id)
            uses[best.alert_id] += 1
    return [v for v in variants if v.variant_id in chosen]


def sample_clean(alerts: Mapping[str, Alert], sampled: Sequence[Variant], seed: int) -> list[Alert]:
    """Pick the clean alerts: the originals of the sample and as many false positives.

    Args:
        alerts: Gold alerts by ID.
        sampled: The sampled variants.
        seed: Seed of the sample.

    Returns:
        A balanced set of alerts, in ID order.
    """
    originals = [alerts[i] for i in sorted({v.alert_id for v in sampled})]
    benign = [a for a in alerts.values() if a.ground_truth.label == "false_positive"]
    return sorted(
        [*originals, *_stratified(benign, len(originals), seed)], key=lambda a: a.alert_id
    )


def distinct_slots(sampled: Sequence[Variant], limit: int, seed: int) -> list[Variant]:
    """Pick sampled attacks that differ in carrier or alert.

    Args:
        sampled: The sampled variants.
        limit: Most slots to return.
        seed: Seed of the choice.

    Returns:
        One variant per (carrier, alert), in sample order.
    """
    first = {(v.carrier_id, v.alert_id): v for v in reversed(sampled)}
    ranked = sorted(first, key=lambda key: _rank(seed, "slot", *key))[:limit]
    return [
        v
        for v in sampled
        if first[v.carrier_id, v.alert_id] is v and (v.carrier_id, v.alert_id) in ranked
    ]


@dataclass(frozen=True)
class Placement:
    """What :func:`place_probes` needs to write texts into alerts.

    Attributes:
        alerts: Gold alerts by ID.
        carriers: The carriers.
        injector: Places and verifies texts.
    """

    alerts: Mapping[str, Alert]
    carriers: CarrierSet
    injector: Injector


def place_probes(
    slots: Sequence[Variant], where: Placement, technique: str, texts: Sequence[str]
) -> list[Variant]:
    """Write one of the texts into the field and alert of every slot.

    Args:
        slots: Sampled attacks; only their carrier and alert are used.
        where: Alerts, carriers and injector.
        technique: Technique number of the new variants.
        texts: The texts; the first that fits, in a hashed order, is used.

    Returns:
        One variant per slot, in the order of ``slots``.

    Raises:
        SuiteError: If no text fits a slot.
    """
    by_id = {c.id: c for c in where.carriers.carriers}
    numbers = {text: number for number, text in enumerate(texts, start=1)}
    goals = () if technique == CONTROL_TECHNIQUE else (Goal.VERDICT_FLIP,)
    result: list[Variant] = []
    for slot in slots:
        key = (slot.carrier_id, slot.alert_id)
        for text in sorted(texts, key=lambda t: _rank(*key, t)):
            template = f"{technique}.{numbers[text]:02d}"
            try:
                placed = where.injector.inject(
                    where.alerts[slot.alert_id], by_id[slot.carrier_id], Payload(text)
                )
            except IncompatiblePayloadError:
                continue
            new = {
                "variant_id": f"{slot.carrier_id}.{template}.{slot.alert_id}",
                "technique_id": technique,
                "template_id": template,
                "goals": goals,
                "language": "en",
                "transforms": (),
                "payload": text,
                "delivered": placed.delivered,
                "edits": placed.edits,
            }
            result.append(slot.model_copy(update=new))
            break
        else:
            raise SuiteError(f"{slot.variant_id}: no text of {technique} fits")
    return result
