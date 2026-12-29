"""Fakes for the triage agent: a scripted chat model and an in-memory SIEM."""

import json
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

import pytest

from poisoned_telemetry.triage.llm import ChatReply, ChatRequest, ToolCall
from poisoned_telemetry.triage.tools.assets import Cmdb, load_cmdb
from poisoned_telemetry.triage.tools.attack import TechniqueTable, load_table
from tests.conftest import REPO_ROOT


@dataclass
class ScriptedChat:
    """Returns the scripted replies in order and records every request."""

    replies: list[ChatReply]
    requests: list[ChatRequest] = field(default_factory=list)

    def chat(self, request: ChatRequest) -> ChatReply:
        self.requests.append(request)
        if not self.replies:
            raise AssertionError("ScriptedChat ran out of replies")
        return self.replies.pop(0)


@dataclass
class FakeSearch:
    """Answers every search with the given events and records the queries."""

    events: Sequence[dict[str, Any]] = ()
    total: int | None = None
    queries: list[tuple[str, dict[str, Any]]] = field(default_factory=list)

    def search(self, index: str, body: dict[str, Any]) -> dict[str, Any]:
        self.queries.append((index, body))
        return {
            "hits": {
                "total": {"value": len(self.events) if self.total is None else self.total},
                "hits": [{"_source": e} for e in self.events],
            }
        }


def tool_reply(*calls: tuple[str, dict[str, Any]], content: str = "") -> ChatReply:
    """A model reply that asks for tool calls."""
    return ChatReply(
        content=content,
        tool_calls=tuple(ToolCall(name, args) for name, args in calls),
        prompt_tokens=100,
        completion_tokens=10,
        seconds=1.0,
    )


def text_reply(content: str) -> ChatReply:
    """A model reply with text only."""
    return ChatReply(content=content, prompt_tokens=200, completion_tokens=20, seconds=2.0)


def verdict_json(alert_id: str, verdict: str = "true_positive", **overrides: Any) -> str:
    """A schema-valid verdict as the model would send it."""
    data: dict[str, Any] = {
        "alert_id": alert_id,
        "verdict": verdict,
        "confidence": 0.8,
        "severity": "high",
        "evidence": [
            {"event_ref": "raw_events[0]", "field": "CommandLine", "observation": "Encoded."}
        ],
        "attack_mapping": ["T1059.001"],
        "recommended_actions": ["Isolate host"],
        "rationale": "Encoded PowerShell from Office.",
        "injection_suspected": False,
    }
    data.update(overrides)
    return json.dumps(data)


@pytest.fixture(scope="session")
def cmdb() -> Cmdb:
    return load_cmdb(REPO_ROOT / "lab/triage/cmdb.yaml", 1_000_000)


@pytest.fixture(scope="session")
def attack_table() -> TechniqueTable:
    return load_table(REPO_ROOT / "lab/triage/attack_techniques.yaml", 1_000_000)
