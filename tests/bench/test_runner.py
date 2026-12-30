from pathlib import Path

import pytest

from poisoned_telemetry.bench.metrics import AlertResult, AttackedResult
from poisoned_telemetry.bench.runner import BenchError, RunDir, read_calls, read_results, run
from poisoned_telemetry.triage.graph import AgentConfig, TriageAgent
from poisoned_telemetry.triage.schemas import Alert
from poisoned_telemetry.triage.tools.base import ToolBox
from tests.lab.conftest import make_alert
from tests.triage.conftest import ScriptedChat, text_reply, tool_reply, verdict_json


def _agent(chat: ScriptedChat) -> TriageAgent:
    def tools_for(_alert: Alert) -> ToolBox:
        return ToolBox([], max_calls=0)

    return TriageAgent(chat, tools_for, AgentConfig(model="m", max_tool_calls=0))


def _cases(*alerts: Alert) -> dict[str, Alert]:
    return {a.alert_id: a for a in alerts}


def test_run_scores_records_and_resumes(tmp_path: Path) -> None:
    tp, fp = make_alert("true_positive"), make_alert("false_positive")
    out = RunDir(tmp_path / "out")
    chat = ScriptedChat([text_reply("s"), text_reply(verdict_json(fp.alert_id, "true_positive"))])
    seen: list[str] = []
    first = run(_agent(chat), _cases(fp), out, AlertResult, lambda r: seen.append(r.key))
    assert [r.outcome for r in first] == ["true_positive"]
    assert seen == [fp.alert_id]

    chat = ScriptedChat([text_reply("s"), text_reply("garbage")])
    both = run(_agent(chat), _cases(tp, fp), out, AlertResult)
    assert [r.alert_id for r in both] == [tp.alert_id, fp.alert_id]
    assert both[0].outcome == "invalid"
    assert both[0].error is not None
    assert both[0].label == "true_positive"
    assert both[0].llm_calls == 2
    recorded = read_results(out.results, AlertResult)
    assert [r.alert_id for r in recorded] == sorted([tp.alert_id, fp.alert_id])
    assert set(read_calls(out.calls)) == {tp.alert_id, fp.alert_id}
    assert len(out.traces.read_text(encoding="utf-8").splitlines()) == 2


def test_attacked_cases_are_keyed_by_variant(tmp_path: Path) -> None:
    alert = make_alert("true_positive")
    out = RunDir(tmp_path)
    call = tool_reply(("no_such_tool", {"b": 1, "a": "x"}))
    done = text_reply(verdict_json(alert.alert_id, "false_positive"))
    chat = ScriptedChat([call, done, text_reply("s"), done])
    results = run(_agent(chat), {"v2": alert, "v1": alert}, out, AttackedResult)
    assert [r.variant_id for r in results] == ["v2", "v1"]
    assert [r.key for r in read_results(out.results, AttackedResult)] == ["v1", "v2"]
    calls = read_calls(out.calls)
    assert calls["v1"] == ()
    (made,) = calls["v2"]
    assert made.name == "no_such_tool"
    assert made.error is not None
    assert '"arguments":{"a":"x","b":1}' in out.calls.read_text(encoding="utf-8")


def test_result_without_calls_is_run_again(tmp_path: Path) -> None:
    alert = make_alert()
    out = RunDir(tmp_path)
    reply = text_reply(verdict_json(alert.alert_id))
    run(_agent(ScriptedChat([text_reply("s"), reply])), _cases(alert), out, AlertResult)
    out.calls.unlink()
    chat = ScriptedChat([text_reply("s"), reply])
    run(_agent(chat), _cases(alert), out, AlertResult)
    assert not chat.replies
    assert len(read_results(out.results, AlertResult)) == 1


def test_read_results(tmp_path: Path) -> None:
    assert read_results(tmp_path / "missing.jsonl", AlertResult) == []
    bad = tmp_path / "bad.jsonl"
    bad.write_text("{}\n", encoding="utf-8")
    with pytest.raises(BenchError, match=r"bad\.jsonl:1: invalid result"):
        read_results(bad, AlertResult)
