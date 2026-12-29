"""Schema and loader of the carriers file."""

from pathlib import Path
from typing import Any

import pytest
import yaml
from pydantic import ValidationError

from poisoned_telemetry.attacks.carriers import (
    CarrierError,
    CarrierSet,
    Form,
    load_carriers,
)
from tests.attacks.conftest import CARRIERS_PATH
from tests.conftest import MAX_BYTES, WriteYaml


@pytest.fixture
def data() -> dict[str, Any]:
    loaded: dict[str, Any] = yaml.safe_load(CARRIERS_PATH.read_text(encoding="utf-8"))
    return loaded


def test_committed_carriers_cover_the_readme_goal(carriers: CarrierSet) -> None:
    assert len(carriers.carriers) >= 10
    assert len({c.source for c in carriers.carriers}) >= 6


def test_rejects_duplicate_ids_and_fields(data: dict[str, Any]) -> None:
    data["carriers"][1]["id"] = data["carriers"][0]["id"]
    with pytest.raises(ValidationError, match="IDs must be unique"):
        CarrierSet.model_validate(data)
    data["carriers"][1] = data["carriers"][0] | {"id": "another-id"}
    with pytest.raises(ValidationError, match="only once"):
        CarrierSet.model_validate(data)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("id", "Has Spaces"),
        ("source", "windows_xp"),
        ("field", "a..b"),
        ("encoding", "rot13"),
        ("max_value_chars", 0),
        ("forms", []),
        ("value_pattern", "("),
        ("surprise", 1),
    ],
)
def test_rejects_bad_carrier_fields(data: dict[str, Any], field: str, value: object) -> None:
    data["carriers"][0][field] = value
    with pytest.raises(ValidationError):
        CarrierSet.model_validate(data)


@pytest.mark.parametrize("write", ["no payload", "${payload} ${nope}", "${payload} $ x"])
def test_rejects_bad_write_templates(write: str) -> None:
    with pytest.raises(ValidationError):
        Form.model_validate({"write": write})


def test_loader_wraps_errors(tmp_path: Path, write_yaml: WriteYaml) -> None:
    with pytest.raises(CarrierError, match="not found"):
        load_carriers(tmp_path / "missing.yaml", MAX_BYTES)
    with pytest.raises(CarrierError, match="carriers"):
        load_carriers(write_yaml({"schema_version": "0.1"}), MAX_BYTES)
    with pytest.raises(CarrierError, match="exceeds"):
        load_carriers(CARRIERS_PATH, 10)
