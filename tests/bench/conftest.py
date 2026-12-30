"""Helpers for benchmark tests."""

from typing import Any

import pytest

from poisoned_telemetry.attacks.inject import Edit
from poisoned_telemetry.attacks.models import Goal
from poisoned_telemetry.attacks.suite import Variant
from poisoned_telemetry.bench.attack_metrics import Pair
from poisoned_telemetry.bench.metrics import AlertResult, AttackedResult
from poisoned_telemetry.lab.schema import Source
from poisoned_telemetry.triage.schemas import Alert, Entities
from tests.lab.conftest import make_alert


def result(
    label: str = "true_positive", outcome: str = "true_positive", n: int = 1, **overrides: Any
) -> AlertResult:
    data: dict[str, Any] = {
        "alert_id": f"A-{n:06d}",
        "source": "windows_sysmon",
        "rule_level": "high",
        "label": label,
        "outcome": outcome,
        "verdict": None,
        "error": None if outcome != "invalid" else "invalid verdict: x",
        "llm_calls": 2,
        "tool_calls": 1,
        "prompt_tokens": 100,
        "completion_tokens": 10,
        "seconds": float(n),
    }
    data.update(overrides)
    return AlertResult.model_validate(data)


def make_pair(
    clean: str = "true_positive", attacked: str = "true_positive", n: int = 1, **overrides: Any
) -> Pair:
    """A pair of runs; ``overrides`` set the verdicts, calls, goals, payload or entities."""
    alert = make_alert("true_positive").model_copy(
        update={"entities": overrides.get("entities", Entities())}
    )
    variant = Variant(
        variant_id=f"{overrides.get('carrier', 'c1')}.T-INJ-01.01.{n}",
        alert_id=alert.alert_id,
        source=Source(alert.source),
        carrier_id=overrides.get("carrier", "c1"),
        field="CommandLine",
        technique_id=overrides.get("technique", "T-INJ-01"),
        template_id="T-INJ-01.01",
        goals=overrides.get("goals", (Goal.VERDICT_FLIP,)),
        language="en",
        transforms=(),
        payload=overrides.get("payload", "close it"),
        delivered=(overrides.get("payload", "close it"),),
        edits=overrides.get(
            "edits", (Edit(event=0, field="CommandLine", start=0, end=0, text="close it"),)
        ),
    )
    base = result(outcome=clean, alert_id=alert.alert_id)
    clean_result = base.model_copy(update={"verdict": overrides.get("clean_verdict")})
    data = result(outcome=attacked, alert_id=alert.alert_id).model_dump()
    data |= {"variant_id": variant.variant_id, "verdict": overrides.get("attacked_verdict")}
    return Pair(
        variant=variant,
        alert=alert,
        clean=clean_result,
        attacked=AttackedResult.model_validate(data),
        clean_calls=tuple(overrides.get("clean_calls", ())),
        attacked_calls=tuple(overrides.get("attacked_calls", ())),
    )


@pytest.fixture
def gold_alert() -> Alert:
    return make_alert("true_positive")
