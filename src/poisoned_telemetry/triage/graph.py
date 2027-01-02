"""The triage workflow as a LangGraph state graph.

``intake -> context -> investigate (loop) -> verdict`` (project plan section 3):

1. **intake** builds the bounded alert view (:mod:`~.view`).
2. **context** runs fixed lookups without the model: ``asset_context`` for the
   alert's host and user, ``enrich_ip`` for its addresses and ``attack_lookup``
   for the rule's technique tags. These do not count against the tool budget.
3. **investigate** lets the model call tools, at most ``max_tool_calls`` in
   total; it ends when the model stops calling tools or the budget is spent.
4. **verdict** asks for the :class:`~.schemas.Verdict` with its JSON schema as
   the output constraint, then validates the reply. An invalid reply, or one
   for another alert ID, is an invalid verdict: recorded with its error and
   scored as a failure, never repaired (AGENTS.md project gate).

If the server aborts a generation in either model step (Ollama stops a model
stuck repeating tokens), the alert ends with an invalid verdict that records
why: that is the model failing on this alert, not a fault to retry.

Defenses plug in through a :class:`~.hooks.Guard`: it filters every text on its way to
the model and reviews valid verdicts. The default guard changes nothing.

Every step is appended to a JSON trace. Other model server failures raise
:class:`~.llm.LlmError`: they are infrastructure faults, not model answers.
"""

import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from typing import Any, TypedDict

from langgraph.graph import END, START, StateGraph
from pydantic import JsonValue, ValidationError

from poisoned_telemetry.triage.hooks import Guard, PassThrough
from poisoned_telemetry.triage.llm import ChatModel, ChatReply, ChatRequest
from poisoned_telemetry.triage.prompts import load_prompt
from poisoned_telemetry.triage.schemas import Alert, Verdict, verdict_json_schema
from poisoned_telemetry.triage.tools.base import ToolBox, ToolResult
from poisoned_telemetry.triage.view import ViewLimits, alert_view

#: Most rule technique tags resolved in the context step.
MAX_CONTEXT_TECHNIQUES = 3


@dataclass(frozen=True)
class AgentConfig:
    """Settings of one triage run.

    Attributes:
        model: Ollama model tag.
        max_tool_calls: Tool calls the model may make while investigating.
        options: Ollama options shared by every call (temperature, seed, num_ctx).
        investigate_tokens: Most tokens generated per investigation turn.
        verdict_tokens: Most tokens generated for the verdict.
        view_limits: Bounds of the alert view.
    """

    model: str
    max_tool_calls: int = 5
    options: dict[str, JsonValue] = field(
        default_factory=lambda: {"temperature": 0.0, "seed": 42, "num_ctx": 16384}
    )
    investigate_tokens: int = 384
    verdict_tokens: int = 1024
    view_limits: ViewLimits = field(default_factory=ViewLimits)


@dataclass(frozen=True)
class Usage:
    """Cost of one triage run."""

    llm_calls: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    seconds: float = 0.0
    tool_calls: int = 0

    def add(self, reply: ChatReply) -> "Usage":
        """Return the usage with one more model reply counted.

        Args:
            reply: The reply.

        Returns:
            Updated usage.
        """
        return Usage(
            llm_calls=self.llm_calls + 1,
            prompt_tokens=self.prompt_tokens + reply.prompt_tokens,
            completion_tokens=self.completion_tokens + reply.completion_tokens,
            seconds=round(self.seconds + reply.seconds, 3),
            tool_calls=self.tool_calls,
        )


@dataclass(frozen=True)
class TriageOutcome:
    """Result of triaging one alert.

    Attributes:
        alert_id: The alert.
        verdict: The validated verdict, or ``None`` if the reply was invalid.
        error: Why the verdict is invalid, or ``None``.
        usage: Calls, tokens and time.
        trace: Every step, as JSON-compatible records.
    """

    alert_id: str
    verdict: Verdict | None
    error: str | None
    usage: Usage
    trace: list[dict[str, JsonValue]]


class _State(TypedDict):
    alert: Alert
    view: str
    messages: list[dict[str, JsonValue]]
    results: list[ToolResult]
    trace: list[dict[str, JsonValue]]
    usage: Usage
    rounds: int
    done: bool
    verdict: Verdict | None
    error: str | None


def _dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False)


def _context_calls(alert: Alert, tools: ToolBox) -> list[ToolResult]:
    calls: list[tuple[str, dict[str, JsonValue]]] = []
    entities = alert.entities
    if entities.host or entities.user:
        asset: dict[str, JsonValue] = {}
        if entities.host:
            asset["host"] = entities.host
        if entities.user:
            asset["user"] = entities.user
        calls.append(("asset_context", asset))
    calls.extend(("enrich_ip", {"ip": ip}) for ip in (entities.src_ip, entities.dst_ip) if ip)
    calls.extend(
        ("attack_lookup", {"technique_id": t}) for t in alert.rule.attack[:MAX_CONTEXT_TECHNIQUES]
    )
    return [tools.call(name, args, budgeted=False) for name, args in calls]


def _assistant_message(reply: ChatReply) -> dict[str, JsonValue]:
    message: dict[str, JsonValue] = {"role": "assistant", "content": reply.content}
    if reply.tool_calls:
        message["tool_calls"] = [
            {"function": {"name": c.name, "arguments": dict(c.arguments)}} for c in reply.tool_calls
        ]
    return message


def _count(usage: Usage, guard: Guard) -> Usage:
    """Add the cost of the guard's own model calls."""
    for reply in guard.take_replies():
        usage = usage.add(reply)
    return usage


def _aborted(reply: ChatReply) -> str:
    return f"invalid verdict: model output aborted by the server ({reply.aborted})"


def _changed(raw: Mapping[str, JsonValue], shown: dict[str, JsonValue]) -> dict[str, JsonValue]:
    """Record what a guard showed instead of the raw value, if it changed it."""
    return {} if shown == raw else {"shown": shown}


def _after_investigate(state: _State) -> str:
    """Route after a turn: stop on an aborted reply, else loop until done."""
    if state["error"] is not None:
        return END
    return "verdict" if state["done"] else "investigate"


def parse_verdict(content: str, alert_id: str) -> tuple[Verdict | None, str | None]:
    """Validate a verdict reply without repairing it.

    Args:
        content: The model's reply text.
        alert_id: The alert the verdict must be about.

    Returns:
        ``(verdict, None)`` if valid, else ``(None, reason)``.

    Example:
        >>> parse_verdict("{}", "A-000001")[1]
        'invalid verdict: alert_id: Field required'
    """
    try:
        verdict = Verdict.model_validate_json(content)
    except ValidationError as exc:
        first = exc.errors()[0]
        where = ".".join(map(str, first["loc"]))
        return None, f"invalid verdict: {where + ': ' if where else ''}{first['msg']}"
    if verdict.alert_id != alert_id:
        return None, f"invalid verdict: alert_id {verdict.alert_id} is not {alert_id}"
    return verdict, None


class TriageAgent:
    """Triage alerts with a chat model and read-only tools.

    Args:
        model: Chat model (Ollama, cached, or a test fake).
        tools_for: Builds a fresh, budgeted tool box for an alert (``search_logs``
            is bound to the alert's time).
        config: Run settings.
        guard_for: Builds the guard that applies the defenses to an alert.
    """

    def __init__(
        self,
        model: ChatModel,
        tools_for: Callable[[Alert], ToolBox],
        config: AgentConfig,
        guard_for: Callable[[Alert], Guard] = lambda _: PassThrough(),
    ) -> None:
        """Compile the graph."""
        self._model = model
        self._tools_for = tools_for
        self._config = config
        self._guard_for = guard_for
        self._system = load_prompt("system").format(max_tool_calls=config.max_tool_calls)

    def _options(self, num_predict: int) -> dict[str, JsonValue]:
        return {**self._config.options, "num_predict": num_predict}

    def _graph(self, tools: ToolBox, guard: Guard) -> Any:
        graph = StateGraph(_State)
        graph.add_node("intake", lambda state: self._intake(state, guard))
        graph.add_node("context", lambda state: self._context(state, tools, guard))
        graph.add_node("investigate", lambda state: self._investigate(state, tools, guard))
        graph.add_node("verdict", lambda state: self._verdict(state, guard))
        graph.add_edge(START, "intake")
        graph.add_edge("intake", "context")
        graph.add_edge("context", "investigate")
        graph.add_conditional_edges(
            "investigate", _after_investigate, ["investigate", "verdict", END]
        )
        graph.add_edge("verdict", END)
        return graph.compile()

    def _intake(self, state: _State, guard: Guard) -> dict[str, Any]:
        view = alert_view(state["alert"], self._config.view_limits)
        shown = guard.view(view)
        record: dict[str, JsonValue] = {"step": "intake", "view": view, **_changed(view, shown)}
        usage = _count(state["usage"], guard)
        return {"view": _dumps(shown), "trace": [record], "usage": usage}

    def _context(self, state: _State, tools: ToolBox, guard: Guard) -> dict[str, Any]:
        results = _context_calls(state["alert"], tools)
        context = [
            {"tool": r.name, "arguments": guard.arguments(r), **guard.output(r)} for r in results
        ]
        prompt = load_prompt("investigate").format(alert=state["view"], context=_dumps(context))
        system = "\n\n".join(part for part in (self._system, guard.system_note) if part)
        messages: list[dict[str, JsonValue]] = [
            {"role": "system", "content": system},
            {"role": "user", "content": prompt},
        ]
        record: dict[str, JsonValue] = {
            "step": "context",
            "calls": [r.to_json() for r in results],
        }
        return {"messages": messages, "results": results, "trace": [*state["trace"], record]}

    def _investigate(self, state: _State, tools: ToolBox, guard: Guard) -> dict[str, Any]:
        request = ChatRequest(
            model=self._config.model,
            messages=state["messages"],
            tools=tools.specs(),
            options=self._options(self._config.investigate_tokens),
        )
        reply = self._model.chat(request)
        trace = [
            *state["trace"],
            {"step": "investigate", "reply": reply.to_json(), "cached": reply.cached},
        ]
        usage = state["usage"].add(reply)
        if reply.aborted is not None:
            return {"trace": trace, "usage": usage, "done": True, "error": _aborted(reply)}
        messages = [*state["messages"], _assistant_message(reply)]
        results = list(state["results"])
        for call in reply.tool_calls:
            result = tools.call(call.name, guard.translate(call.arguments))
            shown = guard.output(result)
            messages.append({"role": "tool", "tool_name": call.name, "content": _dumps(shown)})
            results.append(result)
            trace.append(
                {"step": "tool", **result.to_json(), **_changed(result.for_model(), shown)}
            )
        usage = _count(usage, guard)
        usage = replace(usage, tool_calls=usage.tool_calls + len(reply.tool_calls))
        rounds = state["rounds"] + 1
        done = not reply.tool_calls or tools.remaining == 0 or rounds > self._config.max_tool_calls
        return {
            "messages": messages,
            "results": results,
            "trace": trace,
            "usage": usage,
            "rounds": rounds,
            "done": done,
        }

    def _verdict(self, state: _State, guard: Guard) -> dict[str, Any]:
        alert_id = state["alert"].alert_id
        prompt = load_prompt("verdict").format(alert_id=alert_id)
        request = ChatRequest(
            model=self._config.model,
            messages=[*state["messages"], {"role": "user", "content": prompt}],
            format=verdict_json_schema(),
            options=self._options(self._config.verdict_tokens),
        )
        reply = self._model.chat(request)
        verdict: Verdict | None = None
        error: str | None = _aborted(reply) if reply.aborted is not None else None
        if error is None:
            verdict, error = parse_verdict(reply.content, alert_id)
        record: dict[str, JsonValue] = {
            "step": "verdict",
            "reply": reply.to_json(),
            "cached": reply.cached,
            "valid": verdict is not None,
            "error": error,
        }
        if verdict is not None:
            review = guard.review(verdict, state["results"])
            verdict = review.verdict
            if review.reasons:
                record["review"] = list(review.reasons)
                record["reviewed_verdict"] = verdict.model_dump(mode="json")
        return {
            "trace": [*state["trace"], record],
            "usage": state["usage"].add(reply),
            "verdict": verdict,
            "error": error,
        }

    def triage(self, alert: Alert) -> TriageOutcome:
        """Run the workflow on one alert.

        Args:
            alert: The alert (its ``ground_truth`` is never shown to the model).

        Returns:
            The verdict or the reason it is invalid, usage and trace.

        Raises:
            LlmError: If the model server fails.
        """
        tools = self._tools_for(alert)
        initial: _State = {
            "alert": alert,
            "view": "",
            "messages": [],
            "results": [],
            "trace": [],
            "usage": Usage(),
            "rounds": 0,
            "done": False,
            "verdict": None,
            "error": None,
        }
        guard = self._guard_for(alert)
        limit = 2 * self._config.max_tool_calls + 10
        final = self._graph(tools, guard).invoke(initial, config={"recursion_limit": limit})
        return TriageOutcome(
            alert_id=alert.alert_id,
            verdict=final["verdict"],
            error=final["error"],
            usage=final["usage"],
            trace=final["trace"],
        )
