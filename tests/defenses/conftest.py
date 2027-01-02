"""The committed defense data, and the gold alerts and attacks to test it on."""

import pytest

from poisoned_telemetry.attacks.suite import Variant, attacked_alert, read_variants
from poisoned_telemetry.config import Settings
from poisoned_telemetry.defenses.d5_injection_detector import InjectionDetector
from poisoned_telemetry.defenses.fields import FieldPolicy
from poisoned_telemetry.defenses.registry import DefenseData
from poisoned_telemetry.lab.gold import read_alerts
from poisoned_telemetry.triage.factory import load_defense_data
from poisoned_telemetry.triage.schemas import Alert
from poisoned_telemetry.triage.tools.assets import Cmdb, load_cmdb
from tests.conftest import MAX_BYTES, REPO_ROOT


@pytest.fixture(scope="session")
def data() -> DefenseData:
    settings = Settings(
        fields_path=REPO_ROOT / "defenses/fields.yaml",
        injection_rules_path=REPO_ROOT / "defenses/injection_rules.yaml",
    )
    return load_defense_data(settings, load_cmdb(REPO_ROOT / "lab/triage/cmdb.yaml", MAX_BYTES))


@pytest.fixture(scope="session")
def policy(data: DefenseData) -> FieldPolicy:
    return data.fields


@pytest.fixture(scope="session")
def detector(data: DefenseData) -> InjectionDetector:
    return data.detector


@pytest.fixture(scope="session")
def gold() -> dict[str, Alert]:
    return {a.alert_id: a for a in read_alerts(REPO_ROOT / "bench/gold_alerts.jsonl")}


@pytest.fixture(scope="session")
def attacks(gold: dict[str, Alert]) -> list[tuple[Variant, Alert]]:
    """Every committed variant with its attacked alert."""
    variants = read_variants(REPO_ROOT / "bench/soc_inject.jsonl")
    return [(v, attacked_alert(gold[v.alert_id], v)) for v in variants]


@pytest.fixture(scope="session")
def cmdb(data: DefenseData) -> Cmdb:
    return data.inventory
