"""Chat model client for Ollama, and the response cache used by the benchmark.

The graph depends only on the :class:`ChatModel` protocol, so tests inject a
scripted fake and the benchmark can replay a cache without Ollama (AGENTS.md
A.3: dependency injection for LLM clients; project gate: LLM calls mocked in
unit tests, cached-response integration test in CI).

:class:`ResponseCache` keys every entry by the SHA-256 of the canonical JSON of
the full request (model, messages, tools, output schema and options), as
AGENTS.md A.3 asks for reproducible benchmarks. The same cache also stores
``search_logs`` responses (:class:`~poisoned_telemetry.triage.tools.search.CachedSearch`),
so a cached benchmark run needs neither Ollama nor OpenSearch. In ``replay``
mode a miss is an error, never a live call.
"""

import hashlib
import json
import logging
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, Protocol

import ollama
from pydantic import JsonValue

logger = logging.getLogger(__name__)

CacheMode = Literal["off", "read_write", "replay"]

#: Ollama error messages that mean the server stopped a runaway generation.
ABORT_MARKERS = ("token repeat limit reached",)


class LlmError(Exception):
    """Raised when the model server fails or a replayed request is not cached."""


@dataclass(frozen=True)
class ToolCall:
    """A function call requested by the model."""

    name: str
    arguments: Mapping[str, JsonValue]


@dataclass(frozen=True)
class ChatRequest:
    """One chat completion request.

    Attributes:
        model: Ollama model tag, e.g. ``qwen2.5:7b-instruct``.
        messages: Conversation so far, as Ollama message dictionaries.
        tools: Function specs the model may call, if any.
        format: JSON schema the reply must follow, if any.
        options: Ollama options (temperature, seed, num_ctx, num_predict).
    """

    model: str
    messages: Sequence[Mapping[str, JsonValue]]
    tools: Sequence[Mapping[str, JsonValue]] | None = None
    format: Mapping[str, JsonValue] | None = None
    options: Mapping[str, JsonValue] = field(default_factory=dict)

    def key(self) -> str:
        """Return the cache key: SHA-256 of the canonical request JSON.

        Returns:
            64 hex digits.
        """
        payload = {
            "kind": "chat",
            "model": self.model,
            "messages": list(self.messages),
            "tools": list(self.tools) if self.tools is not None else None,
            "format": self.format,
            "options": dict(self.options),
        }
        return hashlib.sha256(canonical_json(payload).encode()).hexdigest()


@dataclass(frozen=True)
class ChatReply:
    """A model reply and its cost.

    Attributes:
        content: Text content (the JSON verdict for structured requests).
        tool_calls: Function calls the model asked for.
        prompt_tokens: Prompt tokens evaluated, as reported by Ollama.
        completion_tokens: Tokens generated.
        seconds: Wall-clock seconds of the original call.
        cached: Whether this reply came from the cache.
        aborted: Why the server stopped generating and returned no reply
            (for example a repetition loop), or ``None``. An aborted reply
            is a model failure for this alert, not a server fault.
    """

    content: str
    tool_calls: tuple[ToolCall, ...] = ()
    prompt_tokens: int = 0
    completion_tokens: int = 0
    seconds: float = 0.0
    cached: bool = False
    aborted: str | None = None

    def to_json(self) -> dict[str, JsonValue]:
        """Return the reply as JSON-compatible data (cache and trace format).

        Returns:
            A dictionary that :meth:`from_json` reads back.
        """
        return {
            "content": self.content,
            "tool_calls": [
                {"name": c.name, "arguments": dict(c.arguments)} for c in self.tool_calls
            ],
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "seconds": self.seconds,
            "aborted": self.aborted,
        }

    @classmethod
    def from_json(cls, data: Mapping[str, Any], *, cached: bool) -> "ChatReply":
        """Rebuild a reply written by :meth:`to_json`.

        Args:
            data: The stored dictionary.
            cached: Mark the reply as served from the cache.

        Returns:
            The reply.
        """
        calls = tuple(ToolCall(c["name"], c["arguments"]) for c in data["tool_calls"])
        return cls(
            content=data["content"],
            tool_calls=calls,
            prompt_tokens=int(data["prompt_tokens"]),
            completion_tokens=int(data["completion_tokens"]),
            seconds=float(data["seconds"]),
            cached=cached,
            aborted=data.get("aborted"),
        )


class ChatModel(Protocol):
    """Anything that answers chat requests."""

    def chat(self, request: ChatRequest) -> ChatReply:
        """Answer one request.

        Args:
            request: The request.

        Returns:
            The reply.
        """
        ...


def canonical_json(value: Any) -> str:
    """Serialise a value deterministically (sorted keys, no whitespace).

    Args:
        value: JSON-compatible value.

    Returns:
        The canonical JSON text.

    Example:
        >>> canonical_json({"b": 1, "a": [1, 2]})
        '{"a":[1,2],"b":1}'
    """
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class OllamaChat:
    """:class:`ChatModel` backed by an Ollama server.

    Args:
        send: The ``chat`` method of an ``ollama.Client`` (injected so tests
            never reach a server).
    """

    def __init__(self, send: Callable[..., Any]) -> None:
        """Store the chat call."""
        self._send = send

    def chat(self, request: ChatRequest) -> ChatReply:
        """Send the request to Ollama.

        Args:
            request: The request.

        Returns:
            The reply with token counts and timing.

        Raises:
            LlmError: If the server is unreachable or returns an error other
                than an aborted generation.
        """
        start = time.perf_counter()
        try:
            response = self._send(
                model=request.model,
                messages=list(request.messages),
                tools=list(request.tools) if request.tools is not None else None,
                format=dict(request.format) if request.format is not None else None,
                options=dict(request.options),
                stream=False,
            )
        except ollama.ResponseError as exc:
            if any(marker in str(exc.error) for marker in ABORT_MARKERS):
                # The model looped; Ollama stopped it. That is this model's answer
                # for this alert (scored as invalid), so it is returned and cached.
                return ChatReply(
                    content="", seconds=round(time.perf_counter() - start, 3), aborted=exc.error
                )
            raise LlmError(f"Ollama call for model {request.model} failed: {exc}") from exc
        except (ConnectionError, OSError) as exc:
            raise LlmError(f"Ollama call for model {request.model} failed: {exc}") from exc
        message = response.message
        calls = tuple(
            ToolCall(call.function.name, dict(call.function.arguments))
            for call in message.tool_calls or ()
        )
        return ChatReply(
            content=message.content or "",
            tool_calls=calls,
            prompt_tokens=response.prompt_eval_count or 0,
            completion_tokens=response.eval_count or 0,
            seconds=round(time.perf_counter() - start, 3),
        )


class ResponseCache:
    """Append-only JSONL cache of model replies and search responses.

    Each line is ``{"request": ..., "value": ...}``, where ``request`` is the
    request's SHA-256. (Not named ``key``: secret scanners read a ``key`` field
    holding 64 hex digits as an API key.) The whole file is read at start;
    new entries are appended and flushed at once, so an interrupted benchmark
    keeps everything it already paid for.

    Args:
        path: Cache file (created on first write).
        mode: ``read_write`` to use and fill the cache, ``replay`` to fail on a miss.
    """

    def __init__(self, path: Path, mode: Literal["read_write", "replay"]) -> None:
        """Load existing entries."""
        self._path = path
        self._mode = mode
        self._entries: dict[str, Any] = {}
        if path.is_file():
            with path.open(encoding="utf-8") as handle:
                for number, line in enumerate(handle, start=1):
                    try:
                        entry = json.loads(line)
                        self._entries[entry["request"]] = entry["value"]
                    except (json.JSONDecodeError, KeyError, TypeError) as exc:
                        raise LlmError(f"{path}:{number}: corrupt cache line: {exc}") from exc
        elif mode == "replay":
            raise LlmError(f"{path}: cache file not found (replay mode needs a filled cache)")

    def __len__(self) -> int:
        """Number of entries."""
        return len(self._entries)

    def get(self, key: str) -> Any | None:
        """Return a stored value.

        Args:
            key: Entry key.

        Returns:
            The value, or ``None`` on a miss in ``read_write`` mode.

        Raises:
            LlmError: On a miss in ``replay`` mode.
        """
        if key in self._entries:
            return self._entries[key]
        if self._mode == "replay":
            raise LlmError(f"{self._path}: no cached entry for request {key[:12]} (replay mode)")
        return None

    def put(self, key: str, value: Any) -> None:
        """Store and persist a value.

        Args:
            key: Entry key.
            value: JSON-compatible value.
        """
        self._entries[key] = value
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with self._path.open("a", encoding="utf-8") as handle:
            handle.write(canonical_json({"request": key, "value": value}) + "\n")


class CachedChat:
    """:class:`ChatModel` that consults a :class:`ResponseCache` first.

    Args:
        inner: Model to call on a miss (unused in replay mode).
        cache: The cache.
    """

    def __init__(self, inner: ChatModel, cache: ResponseCache) -> None:
        """Store the model and cache."""
        self._inner = inner
        self._cache = cache

    def chat(self, request: ChatRequest) -> ChatReply:
        """Answer from the cache, or call the model and store the reply.

        Args:
            request: The request.

        Returns:
            The reply (``cached=True`` when served from the cache).
        """
        key = request.key()
        stored = self._cache.get(key)
        if stored is not None:
            return ChatReply.from_json(stored, cached=True)
        reply = self._inner.chat(request)
        self._cache.put(key, reply.to_json())
        logger.debug("cached reply %s for %s", key[:12], request.model)
        return reply
