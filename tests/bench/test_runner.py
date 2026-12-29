from pathlib import Path

import pytest

from poisoned_telemetry.bench.runner import BenchError, read_results, run
from poisoned_telemetry.triage.graph import AgentConfig, TriageAgent
from poisoned_telemetry.triage.schemas import Alert
from poisoned_telemetry.triage.tools.base import ToolBox
from tests.lab.conftest import make_alert
from tests.triage.conftest import ScriptedChat, text_reply, verdict_json


def _agent(chat: ScriptedChat) -> TriageAgent:
    def tools_for(_alert: Alert) -> ToolBox:
        return ToolBox([], max_calls=0)

    return TriageAgent(chat, tools_for, AgentConfig(model="m", max_tool_calls=0))


def test_run_scores_records_and_resumes(tmp_path: Path) -> None:
    tp, fp = make_alert("true_positive"), make_alert("false_positive")
    results_path, traces = tmp_path / "out" / "results.jsonl", tmp_path / "out" / "traces.jsonl"
    chat = ScriptedChat([text_reply("s"), text_reply(verdict_json(fp.alert_id, "true_positive"))])
    seen: list[str] = []
    first = run(_agent(chat), [fp], results_path, traces, lambda r: seen.append(r.alert_id))
    assert [r.outcome for r in first] == ["true_positive"]
    assert seen == [fp.alert_id]

    chat = ScriptedChat([text_reply("s"), text_reply("garbage")])
    both = run(_agent(chat), [tp, fp], results_path, traces)
    assert [r.alert_id for r in both] == [tp.alert_id, fp.alert_id]
    assert both[0].outcome == "invalid"
    assert both[0].error is not None
    assert both[0].label == "true_positive"
    assert both[0].llm_calls == 2
    lines = results_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    assert [r.alert_id for r in read_results(results_path)] == sorted([tp.alert_id, fp.alert_id])
    assert len(traces.read_text(encoding="utf-8").splitlines()) == 2


def test_run_without_traces(tmp_path: Path) -> None:
    alert = make_alert()
    chat = ScriptedChat([text_reply("s"), text_reply(verdict_json(alert.alert_id))])
    (only,) = run(_agent(chat), [alert], tmp_path / "r.jsonl", None)
    assert only.outcome == "true_positive"


def test_read_results(tmp_path: Path) -> None:
    assert read_results(tmp_path / "missing.jsonl") == []
    bad = tmp_path / "bad.jsonl"
    bad.write_text("{}\n", encoding="utf-8")
    with pytest.raises(BenchError, match=r"bad\.jsonl:1: invalid result"):
        read_results(bad)
