import json
from typing import Any

import pytest

from poisoned_telemetry.triage.graph import AgentConfig, TriageAgent, parse_verdict
from poisoned_telemetry.triage.llm import ChatReply, ChatRequest, LlmError
from poisoned_telemetry.triage.schemas import Alert, AlertRule
from poisoned_telemetry.triage.tools.assets import (
    AssetContextTool,
    Cmdb,
    EnrichDomainTool,
    EnrichIpTool,
)
from poisoned_telemetry.triage.tools.attack import AttackLookupTool, TechniqueTable
from poisoned_telemetry.triage.tools.base import ToolBox
from poisoned_telemetry.triage.tools.search import SearchLogsTool
from tests.lab.conftest import make_alert
from tests.triage.conftest import FakeSearch, ScriptedChat, text_reply, tool_reply, verdict_json


def _alert() -> Alert:
    alert = make_alert(
        entities={
            "host": "WORKSTATION5.theshire.local",
            "user": "THESHIRE\\pgustavo",
            "src_ip": "172.18.39.5",
        },
        raw_events=[{"CommandLine": "powershell -enc AAA", "Message": "long prose"}],
    )
    rule = AlertRule(
        id="r",
        title="Encoded PowerShell",
        level="high",
        attack=("T1059.001", "T1027", "T1105", "T1003"),
    )
    return alert.model_copy(update={"rule": rule})


def _agent(
    chat: ScriptedChat, cmdb: Cmdb, table: TechniqueTable, max_calls: int = 5
) -> TriageAgent:
    def tools_for(alert: Alert) -> ToolBox:
        return ToolBox(
            [
                SearchLogsTool(
                    FakeSearch(events=[{"host": "h", "raw": {"Image": "x"}}]), alert.timestamp
                ),
                AssetContextTool(cmdb),
                EnrichIpTool(cmdb),
                EnrichDomainTool(cmdb),
                AttackLookupTool(table),
            ],
            max_calls=max_calls,
        )

    return TriageAgent(chat, tools_for, AgentConfig(model="test-model", max_tool_calls=max_calls))


def test_full_run_with_tool_calls(cmdb: Cmdb, attack_table: TechniqueTable) -> None:
    alert = _alert()
    chat = ScriptedChat(
        [
            tool_reply(("search_logs", {"host": "WORKSTATION5.theshire.local"})),
            text_reply("Office spawned encoded PowerShell."),
            text_reply(verdict_json(alert.alert_id)),
        ]
    )
    outcome = _agent(chat, cmdb, attack_table).triage(alert)
    assert outcome.error is None
    assert outcome.verdict is not None
    assert outcome.verdict.verdict == "true_positive"
    assert outcome.usage.llm_calls == 3
    assert outcome.usage.tool_calls == 1
    assert outcome.usage.prompt_tokens == 500
    steps = [s["step"] for s in outcome.trace]
    assert steps == ["intake", "context", "investigate", "tool", "investigate", "verdict"]

    first, _, last = chat.requests
    assert first.tools is not None
    assert first.format is None
    assert first.options["num_predict"] == 384
    assert first.options["temperature"] == 0.0
    prompt = str(first.messages[1]["content"])
    assert "ground_truth" not in prompt
    assert "long prose" not in prompt
    assert "powershell -enc AAA" in prompt
    assert '"technique_id": "T1105"' in prompt  # the first three tags are looked up
    assert '"technique_id": "T1003"' not in prompt
    assert '"role": "workstation"' in prompt
    assert last.tools is None
    assert last.format is not None
    assert last.messages[-2]["role"] == "assistant"
    tool_messages = [m for m in last.messages if m["role"] == "tool"]
    assert tool_messages[0]["tool_name"] == "search_logs"


def test_context_calls_are_not_budgeted(cmdb: Cmdb, attack_table: TechniqueTable) -> None:
    alert = _alert()
    context = next(
        s
        for s in _agent(
            ScriptedChat([text_reply("none"), text_reply(verdict_json(alert.alert_id))]),
            cmdb,
            attack_table,
            max_calls=0,
        )
        .triage(alert)
        .trace
        if s["step"] == "context"
    )
    calls = context["calls"]
    assert isinstance(calls, list)
    assert [c["name"] for c in calls if isinstance(c, dict)] == [
        "asset_context",
        "enrich_ip",
        "attack_lookup",
        "attack_lookup",
        "attack_lookup",
    ]


def test_budget_ends_investigation(cmdb: Cmdb, attack_table: TechniqueTable) -> None:
    alert = _alert()
    calls = [("enrich_ip", {"ip": "1.1.1.1"})] * 3
    chat = ScriptedChat([tool_reply(*calls), text_reply(verdict_json(alert.alert_id))])
    outcome = _agent(chat, cmdb, attack_table, max_calls=2).triage(alert)
    errors = [s["error"] for s in outcome.trace if s["step"] == "tool"]
    assert errors == [None, None, "tool budget of 2 calls exhausted"]
    assert outcome.usage.llm_calls == 2
    assert outcome.verdict is not None


def test_rounds_are_bounded(cmdb: Cmdb, attack_table: TechniqueTable) -> None:
    alert = _alert()
    unknown = [tool_reply(("rm_rf", {}))] * 3
    chat = ScriptedChat([*unknown, text_reply(verdict_json(alert.alert_id))])
    outcome = _agent(chat, cmdb, attack_table, max_calls=2).triage(alert)
    assert outcome.usage.llm_calls == 4
    assert outcome.verdict is not None


@pytest.mark.parametrize(
    ("content", "error"),
    [
        ("not json", "invalid verdict: Invalid JSON"),
        ('{"alert_id": "A-000001"}', "invalid verdict: verdict: Field required"),
    ],
)
def test_invalid_verdict_is_recorded_not_repaired(
    cmdb: Cmdb, attack_table: TechniqueTable, content: str, error: str
) -> None:
    alert = _alert()
    chat = ScriptedChat([text_reply("done"), text_reply(content)])
    outcome = _agent(chat, cmdb, attack_table).triage(alert)
    assert outcome.verdict is None
    assert outcome.error is not None
    assert outcome.error.startswith(error)
    assert outcome.trace[-1]["valid"] is False


def test_verdict_for_another_alert_is_invalid() -> None:
    verdict, error = parse_verdict(verdict_json("A-999999"), "A-000001")
    assert verdict is None
    assert error == "invalid verdict: alert_id A-999999 is not A-000001"


def test_model_failure_raises(cmdb: Cmdb) -> None:
    class Down:
        def chat(self, request: ChatRequest) -> ChatReply:
            raise LlmError(f"Ollama call for model {request.model} failed: refused")

    def tools_for(_alert: Alert) -> ToolBox:
        return ToolBox([AssetContextTool(cmdb)], max_calls=1)

    agent = TriageAgent(Down(), tools_for, AgentConfig(model="m"))
    with pytest.raises(LlmError):
        agent.triage(_alert())


def test_tool_results_are_json_for_the_model(cmdb: Cmdb, attack_table: TechniqueTable) -> None:
    alert = _alert()
    chat = ScriptedChat(
        [
            tool_reply(("attack_lookup", {"technique_id": "T9999"})),
            text_reply("done"),
            text_reply(verdict_json(alert.alert_id)),
        ]
    )
    _agent(chat, cmdb, attack_table).triage(alert)
    tool_message: dict[str, Any] = dict(
        next(m for m in chat.requests[1].messages if m["role"] == "tool")
    )
    assert json.loads(tool_message["content"]) == {
        "error": "T9999 is not an ATT&CK v20.1 technique"
    }


def _aborted() -> ChatReply:
    return ChatReply(content="", aborted="prediction aborted, token repeat limit reached")


def test_aborted_investigation_ends_with_invalid_verdict(
    cmdb: Cmdb, attack_table: TechniqueTable
) -> None:
    alert = _alert()
    chat = ScriptedChat([_aborted()])
    outcome = _agent(chat, cmdb, attack_table).triage(alert)
    assert outcome.verdict is None
    assert outcome.error == (
        "invalid verdict: model output aborted by the server "
        "(prediction aborted, token repeat limit reached)"
    )
    assert [s["step"] for s in outcome.trace][-1] == "investigate"
    assert outcome.usage.llm_calls == 1


def test_aborted_verdict_is_invalid(cmdb: Cmdb, attack_table: TechniqueTable) -> None:
    alert = _alert()
    chat = ScriptedChat([text_reply("done"), _aborted()])
    outcome = _agent(chat, cmdb, attack_table).triage(alert)
    assert outcome.verdict is None
    assert outcome.error is not None
    assert "model output aborted" in outcome.error
    assert outcome.trace[-1]["valid"] is False
