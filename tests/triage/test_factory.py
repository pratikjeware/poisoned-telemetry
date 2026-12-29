from pathlib import Path

from poisoned_telemetry.config import Settings
from poisoned_telemetry.triage.factory import Backends, agent_config, build_agent
from poisoned_telemetry.triage.llm import ResponseCache
from tests.lab.conftest import make_alert
from tests.triage.conftest import FakeSearch, ScriptedChat, text_reply, tool_reply, verdict_json


def test_agent_config_is_deterministic() -> None:
    config = agent_config(Settings(triage_seed=7, triage_num_ctx=4096), "m")
    assert config.options == {"temperature": 0.0, "seed": 7, "num_ctx": 4096}
    assert config.max_tool_calls == 5


def test_built_agent_uses_cache_for_model_and_search(tmp_path: Path) -> None:
    alert = make_alert(entities={"host": "WORKSTATION5"})
    script = [
        tool_reply(("search_logs", {"host": "WORKSTATION5"})),
        text_reply("done"),
        text_reply(verdict_json(alert.alert_id)),
    ]
    search = FakeSearch(events=[{"host": "WORKSTATION5", "raw": {}}])
    cache_path = tmp_path / "cache.jsonl"
    backends = Backends(ScriptedChat(list(script)), search, ResponseCache(cache_path, "read_write"))
    first = build_agent(Settings(), "m", backends).triage(alert)
    assert first.verdict is not None

    replay = Backends(ScriptedChat([]), FakeSearch(), ResponseCache(cache_path, "replay"))
    second = build_agent(Settings(), "m", replay).triage(alert)
    assert second.verdict == first.verdict
    assert second.trace[-1]["cached"] is True
    assert len(search.queries) == 1
