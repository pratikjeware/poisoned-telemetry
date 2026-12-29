"""Helpers for benchmark tests."""

from typing import Any

from poisoned_telemetry.bench.metrics import AlertResult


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
