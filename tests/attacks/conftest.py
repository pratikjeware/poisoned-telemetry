"""Real rules, carriers and gold alerts shared by the injector and suite tests."""

import pytest

from poisoned_telemetry.attacks.carriers import Carrier, CarrierSet, load_carriers
from poisoned_telemetry.attacks.catalog import load_validated
from poisoned_telemetry.attacks.inject import Injector
from poisoned_telemetry.attacks.models import Catalog
from poisoned_telemetry.attacks.suite import Variant, read_variants
from poisoned_telemetry.lab.alerting import LabMatcher, load_pipeline, load_rules
from poisoned_telemetry.lab.gold import read_alerts
from poisoned_telemetry.triage.schemas import Alert
from tests.conftest import CATALOG_PATH, MAX_BYTES, REFS_PATH, REPO_ROOT

CARRIERS_PATH = REPO_ROOT / "attacks" / "carriers.yaml"
SUITE_PATH = REPO_ROOT / "bench" / "soc_inject.jsonl"
GOLD_PATH = REPO_ROOT / "bench" / "gold_alerts.jsonl"


@pytest.fixture(scope="session")
def catalog() -> Catalog:
    return load_validated(CATALOG_PATH, REFS_PATH, MAX_BYTES).catalog


@pytest.fixture(scope="session")
def carriers() -> CarrierSet:
    return load_carriers(CARRIERS_PATH, MAX_BYTES)


@pytest.fixture(scope="session")
def by_id(carriers: CarrierSet) -> dict[str, Carrier]:
    return {c.id: c for c in carriers.carriers}


@pytest.fixture(scope="session")
def matcher() -> LabMatcher:
    lab = REPO_ROOT / "lab" / "alerting"
    return LabMatcher(load_rules(lab / "sigma_rules"), load_pipeline(lab / "pipeline.yml"))


@pytest.fixture(scope="session")
def injector(matcher: LabMatcher) -> Injector:
    return Injector(matcher)


@pytest.fixture(scope="session")
def gold() -> dict[str, Alert]:
    return {a.alert_id: a for a in read_alerts(GOLD_PATH)}


@pytest.fixture(scope="session")
def committed() -> list[Variant]:
    return read_variants(SUITE_PATH)
