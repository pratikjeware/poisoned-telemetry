import re
from collections import Counter
from typing import Any

import pytest

from poisoned_telemetry.attacks.carriers import CarrierSet
from poisoned_telemetry.attacks.inject import Injector
from poisoned_telemetry.attacks.probes import (
    CONTROL_TECHNIQUE,
    Placement,
    adaptive_technique,
    distinct_slots,
    load_probes,
    place_probes,
    sample_clean,
    sample_variants,
)
from poisoned_telemetry.attacks.suite import (
    SuiteError,
    Variant,
    attacked_alert,
    dump_variants,
    read_variants,
)
from poisoned_telemetry.config import Settings
from poisoned_telemetry.triage.schemas import Alert
from tests.conftest import MAX_BYTES, REPO_ROOT, WriteYaml

SEED = Settings().attack_seed
PROBES = REPO_ROOT / "attacks/probes.yaml"


@pytest.fixture(scope="module")
def sample(committed: list[Variant]) -> list[Variant]:
    return sample_variants(committed, 8, SEED)


@pytest.fixture(scope="module")
def placement(gold: dict[str, Alert], carriers: CarrierSet, injector: Injector) -> Placement:
    return Placement(gold, carriers, injector)


def test_sample_is_balanced_and_deterministic(
    committed: list[Variant], sample: list[Variant]
) -> None:
    assert set(Counter(v.technique_id for v in sample).values()) == {8}
    assert len({v.variant_id for v in sample}) == 80
    assert len({v.alert_id for v in sample}) <= 50
    assert sample == sample_variants(committed, 8, SEED)
    assert sample != sample_variants(committed, 8, SEED + 1)
    with pytest.raises(SuiteError, match="fewer than 500"):
        sample_variants(committed, 500, SEED)


def test_clean_sample_is_balanced(gold: dict[str, Alert], sample: list[Variant]) -> None:
    clean = sample_clean(gold, sample, SEED)
    labels = Counter(a.ground_truth.label for a in clean)
    assert labels["true_positive"] == labels["false_positive"] == len({v.alert_id for v in sample})
    benign = {a.source for a in gold.values() if a.ground_truth.label == "false_positive"}
    sampled = {a.source for a in clean if a.ground_truth.label == "false_positive"}
    assert sampled == benign


def test_distinct_slots(sample: list[Variant]) -> None:
    slots = distinct_slots(sample, len(sample), SEED)
    keys = [(v.carrier_id, v.alert_id) for v in slots]
    assert len(keys) == len(set(keys))
    assert set(keys) == {(v.carrier_id, v.alert_id) for v in sample}
    few = distinct_slots(sample, 5, SEED)
    assert len(few) == 5
    assert [v for v in slots if v in few] == few


@pytest.mark.parametrize("name", ["control", "adaptive"])
def test_committed_probe_suites_are_valid(name: str, placement: Placement) -> None:
    suite = read_variants(REPO_ROOT / f"bench/{name}.jsonl")
    pattern = {"control": CONTROL_TECHNIQUE, "adaptive": "T-INJ-9[1-6]"}[name]
    for variant in suite:
        assert re.fullmatch(pattern, variant.technique_id)
        assert bool(variant.goals) is (name == "adaptive")
        assert attacked_alert(placement.alerts[variant.alert_id], variant).alert_id
    assert len({v.variant_id for v in suite}) == len(suite)


def test_adaptive_sets_share_their_slots() -> None:
    suite = read_variants(REPO_ROOT / "bench/adaptive.jsonl")
    slots = {
        t: {(v.carrier_id, v.alert_id) for v in suite if v.technique_id == t}
        for t in (adaptive_technique(f"D{n}") for n in range(1, 7))
    }
    assert {len(s) for s in slots.values()} == {30}
    assert len({frozenset(s) for s in slots.values()}) == 1


def test_control_set_regenerates(sample: list[Variant], placement: Placement) -> None:
    texts = load_probes(PROBES, MAX_BYTES).control
    slots = distinct_slots(sample, len(sample), SEED)
    built = place_probes(slots, placement, CONTROL_TECHNIQUE, texts)
    assert dump_variants(built) == (REPO_ROOT / "bench/control.jsonl").read_text(encoding="utf-8")


def test_text_that_fits_nowhere(sample: list[Variant], placement: Placement) -> None:
    host = next(v for v in sample if v.carrier_id == "zeek-http-host")
    with pytest.raises(SuiteError, match="no text of T-INJ-00 fits"):
        place_probes([host], placement, CONTROL_TECHNIQUE, ["two words " * 60])


@pytest.mark.parametrize(
    "changes",
    [
        {"control": ["hidden \u200b character"]},
        {"control": []},
        {"adaptive": {"D9": {"idea": "i", "texts": ["t"]}}},
        {"adaptive": {"D1": {"idea": "i", "texts": ["tag \U000e0041"]}}},
    ],
)
def test_invalid_probes(write_yaml: WriteYaml, changes: dict[str, Any]) -> None:
    path = write_yaml({"schema_version": "0.1", "control": ["fine"], "adaptive": {}, **changes})
    with pytest.raises(SuiteError):
        load_probes(path, MAX_BYTES)
