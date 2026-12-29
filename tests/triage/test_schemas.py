import json
from typing import Any

import pytest
from pydantic import ValidationError

from poisoned_telemetry.triage.schemas import MAX_EVIDENCE, Verdict, verdict_json_schema
from tests.triage.conftest import verdict_json


def _verdict(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(verdict_json("A-000001"))
    data.update(overrides)
    return data


def test_valid_verdict() -> None:
    verdict = Verdict.model_validate(_verdict())
    assert verdict.verdict == "true_positive"
    assert verdict.evidence[0].event_ref == "raw_events[0]"


@pytest.mark.parametrize("ref", ["raw_events[0]", "raw_events[4]", "tool:search_logs", "alert"])
def test_evidence_refs_accepted(ref: str) -> None:
    data = _verdict(evidence=[{"event_ref": ref, "field": "f", "observation": "o"}])
    assert Verdict.model_validate(data).evidence[0].event_ref == ref


@pytest.mark.parametrize(
    "overrides",
    [
        {"verdict": "benign"},
        {"confidence": 1.5},
        {"severity": "informational"},
        {"alert_id": "123"},
        {"rationale": ""},
        {"evidence": [{"event_ref": "events[0]", "field": "f", "observation": "o"}]},
        {"evidence": [{"event_ref": "raw_events[10]", "field": "f", "observation": "o"}]},
        {
            "evidence": [{"event_ref": "alert", "field": "f", "observation": "o"}]
            * (MAX_EVIDENCE + 1)
        },
        {"rationale": "x" * 2001},
        {"extra": 1},
    ],
)
def test_invalid_verdicts_rejected(overrides: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        Verdict.model_validate(_verdict(**overrides))


def test_missing_field_rejected() -> None:
    data = _verdict()
    del data["injection_suspected"]
    with pytest.raises(ValidationError):
        Verdict.model_validate(data)


def test_json_schema_matches_model() -> None:
    schema = verdict_json_schema()
    assert schema["additionalProperties"] is False
    properties = schema["properties"]
    assert isinstance(properties, dict)
    assert set(properties) == set(Verdict.model_fields)
