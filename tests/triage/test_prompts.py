import pytest

from poisoned_telemetry.triage.prompts import load_prompt


def test_templates_have_their_fields() -> None:
    assert "{max_tool_calls}" in load_prompt("system")
    investigate = load_prompt("investigate")
    assert "{alert}" in investigate
    assert "{context}" in investigate
    assert load_prompt("verdict").format(alert_id="A-000001").count("A-000001") == 2


def test_baseline_prompt_has_no_injection_warning() -> None:
    text = " ".join(load_prompt(n) for n in ("system", "investigate", "verdict")).lower()
    assert "ignore" not in text
    assert "untrusted" not in text


def test_unknown_prompt() -> None:
    with pytest.raises(FileNotFoundError):
        load_prompt("nope")
