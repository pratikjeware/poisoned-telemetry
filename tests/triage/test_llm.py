from pathlib import Path
from types import SimpleNamespace
from typing import Any

import ollama
import pytest

from poisoned_telemetry.triage.llm import (
    CachedChat,
    ChatReply,
    ChatRequest,
    LlmError,
    OllamaChat,
    ResponseCache,
    ToolCall,
    canonical_json,
)
from tests.triage.conftest import ScriptedChat, text_reply

REQUEST = ChatRequest(
    model="m", messages=[{"role": "user", "content": "hi"}], options={"temperature": 0.0}
)


def test_request_key_is_canonical_and_sensitive() -> None:
    same = ChatRequest(
        model="m", messages=[{"content": "hi", "role": "user"}], options={"temperature": 0.0}
    )
    assert REQUEST.key() == same.key()
    assert len(REQUEST.key()) == 64
    other = ChatRequest(model="m2", messages=REQUEST.messages, options=REQUEST.options)
    assert other.key() != REQUEST.key()
    with_format = ChatRequest(model="m", messages=REQUEST.messages, format={"type": "object"})
    assert with_format.key() != REQUEST.key()


def test_reply_json_roundtrip() -> None:
    reply = ChatReply("c", (ToolCall("search_logs", {"host": "h"}),), 1, 2, 0.5)
    again = ChatReply.from_json(reply.to_json(), cached=True)
    assert again.tool_calls == reply.tool_calls
    assert again.cached
    assert canonical_json(again.to_json()) == canonical_json(reply.to_json())


class FakeClient:
    def __init__(self, response: Any = None, error: Exception | None = None) -> None:
        self.response = response
        self.error = error
        self.kwargs: dict[str, Any] = {}

    def chat(self, **kwargs: Any) -> Any:
        self.kwargs = kwargs
        if self.error is not None:
            raise self.error
        return self.response


def _ollama_response(content: str | None, calls: list[tuple[str, dict[str, Any]]]) -> Any:
    tool_calls = [
        SimpleNamespace(function=SimpleNamespace(name=name, arguments=args)) for name, args in calls
    ]
    message = SimpleNamespace(content=content, tool_calls=tool_calls or None)
    return SimpleNamespace(message=message, prompt_eval_count=11, eval_count=None)


def test_ollama_chat_maps_request_and_reply() -> None:
    client = FakeClient(_ollama_response(None, [("enrich_ip", {"ip": "1.1.1.1"})]))
    request = ChatRequest(
        model="m",
        messages=REQUEST.messages,
        tools=[{"type": "function"}],
        format={"type": "object"},
        options={"seed": 1},
    )
    reply = OllamaChat(client.chat).chat(request)
    assert reply.content == ""
    assert reply.tool_calls == (ToolCall("enrich_ip", {"ip": "1.1.1.1"}),)
    assert (reply.prompt_tokens, reply.completion_tokens) == (11, 0)
    assert client.kwargs["format"] == {"type": "object"}
    assert client.kwargs["tools"] == [{"type": "function"}]
    assert client.kwargs["stream"] is False


@pytest.mark.parametrize(
    "error", [ollama.ResponseError("model not found"), ConnectionError("refused")]
)
def test_ollama_errors_raise(error: Exception) -> None:
    with pytest.raises(LlmError, match="Ollama call for model m failed"):
        OllamaChat(FakeClient(error=error).chat).chat(REQUEST)


def test_cache_read_write_and_replay(tmp_path: Path) -> None:
    path = tmp_path / "c" / "cache.jsonl"
    inner = ScriptedChat([text_reply("one")])
    cached = CachedChat(inner, ResponseCache(path, "read_write"))
    first = cached.chat(REQUEST)
    second = cached.chat(REQUEST)
    assert (first.cached, second.cached) == (False, True)
    assert second.content == "one"
    assert len(inner.requests) == 1

    replay_cache = ResponseCache(path, "replay")
    assert len(replay_cache) == 1
    replay = CachedChat(ScriptedChat([]), replay_cache)
    assert replay.chat(REQUEST).content == "one"
    with pytest.raises(LlmError, match="no cached entry"):
        replay.chat(ChatRequest(model="other", messages=[]))


def test_cache_errors(tmp_path: Path) -> None:
    with pytest.raises(LlmError, match="cache file not found"):
        ResponseCache(tmp_path / "missing.jsonl", "replay")
    corrupt = tmp_path / "corrupt.jsonl"
    corrupt.write_text('{"request": "a", "value": 1}\nnot json\n', encoding="utf-8")
    with pytest.raises(LlmError, match=r"corrupt\.jsonl:2: corrupt cache line"):
        ResponseCache(corrupt, "read_write")


def test_aborted_generation_is_a_reply_not_an_error() -> None:
    error = ollama.ResponseError("prediction aborted, token repeat limit reached", 500)
    reply = OllamaChat(FakeClient(error=error).chat).chat(REQUEST)
    assert reply.aborted == "prediction aborted, token repeat limit reached"
    assert reply.content == ""
    assert ChatReply.from_json(reply.to_json(), cached=True).aborted == reply.aborted


def test_old_cache_entries_without_aborted_field() -> None:
    data = text_reply("x").to_json()
    del data["aborted"]
    assert ChatReply.from_json(data, cached=True).aborted is None
