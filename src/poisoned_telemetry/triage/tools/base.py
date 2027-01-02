"""Tool interface and the budgeted tool box the agent calls through.

Every tool is read-only, validates its arguments with a pydantic model and
returns bounded JSON. :class:`ToolBox` is the only way the graph runs a tool:
it rejects unknown tools, invalid arguments and calls beyond the budget, and
turns each into an error result the model sees and the trace records. An error
result is not swallowed: it is the tool's answer, as a failed search is for an
analyst (project plan section 9, M2: at most five tool calls per investigation).
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Protocol

from pydantic import BaseModel, ConfigDict, JsonValue, ValidationError


class ToolError(Exception):
    """Raised by a tool when it cannot answer, e.g. an unknown technique ID."""


class ToolArgs(BaseModel):
    """Base class of tool argument models: unknown arguments are rejected."""

    model_config = ConfigDict(extra="forbid", frozen=True)


class Tool(Protocol):
    """A read-only tool the triage agent can call."""

    @property
    def name(self) -> str:
        """Function name shown to the model."""
        ...

    @property
    def description(self) -> str:
        """One-paragraph description shown to the model."""
        ...

    @property
    def args_model(self) -> type[ToolArgs]:
        """Pydantic model of the arguments."""
        ...

    def run(self, args: ToolArgs) -> JsonValue:
        """Answer a validated call.

        Args:
            args: Arguments, an instance of :attr:`args_model`.

        Returns:
            Bounded JSON-compatible output.

        Raises:
            ToolError: If the tool cannot answer.
        """
        ...


@dataclass(frozen=True)
class ToolResult:
    """The outcome of one tool call, as recorded in the trace.

    Attributes:
        name: Tool name the model asked for.
        arguments: Arguments the model gave.
        output: Tool output, or ``None`` on error.
        error: Why the call failed, or ``None``.
    """

    name: str
    arguments: Mapping[str, JsonValue]
    output: JsonValue
    error: str | None = None

    def for_model(self) -> dict[str, JsonValue]:
        """Return what the model is shown for this call.

        Returns:
            ``{"error": ...}`` or ``{"result": ...}``.
        """
        if self.error is not None:
            return {"error": self.error}
        return {"result": self.output}

    def to_json(self) -> dict[str, JsonValue]:
        """Return the trace record of this call.

        Returns:
            JSON-compatible data.
        """
        return {
            "name": self.name,
            "arguments": dict(self.arguments),
            "output": self.output,
            "error": self.error,
        }


class ToolBox:
    """Runs tools by name under a call budget.

    Args:
        tools: Available tools; names must be unique.
        max_calls: Most calls :meth:`call` will run; later calls get an error result.

    Raises:
        ValueError: If two tools share a name or ``max_calls`` is negative.
    """

    def __init__(self, tools: Sequence[Tool], max_calls: int) -> None:
        """Index the tools by name."""
        self._tools = {tool.name: tool for tool in tools}
        if len(self._tools) != len(tools):
            raise ValueError("tool names must be unique")
        if max_calls < 0:
            raise ValueError("max_calls must not be negative")
        self._max_calls = max_calls
        self._used = 0

    @property
    def remaining(self) -> int:
        """Calls left in the budget."""
        return self._max_calls - self._used

    def specs(self) -> list[dict[str, JsonValue]]:
        """Describe the tools in the function-calling format Ollama accepts.

        Returns:
            One ``{"type": "function", "function": {...}}`` entry per tool.
        """
        specs: list[dict[str, JsonValue]] = []
        for tool in self._tools.values():
            schema: dict[str, JsonValue] = tool.args_model.model_json_schema()
            schema.pop("title", None)
            schema.pop("description", None)
            specs.append(
                {
                    "type": "function",
                    "function": {
                        "name": tool.name,
                        "description": tool.description,
                        "parameters": schema,
                    },
                }
            )
        return specs

    def call(
        self, name: str, arguments: Mapping[str, JsonValue], *, budgeted: bool = True
    ) -> ToolResult:
        """Run one call and record its outcome.

        Args:
            name: Tool name.
            arguments: Raw arguments from the model.
            budgeted: Count the call against the budget. The graph's own
                context lookups are not budgeted; the model's calls are.

        Returns:
            The result; failures are error results, never exceptions.
        """
        tool = self._tools.get(name)
        if tool is None:
            return ToolResult(name, arguments, None, f"unknown tool {name!r}")
        if budgeted:
            if self._used >= self._max_calls:
                return ToolResult(
                    name, arguments, None, f"tool budget of {self._max_calls} calls exhausted"
                )
            self._used += 1
        try:
            args = tool.args_model.model_validate(dict(arguments))
        except ValidationError as exc:
            # Sorted so the text does not depend on the order the model wrote the
            # arguments in: the response cache stores them with sorted keys, and a
            # replay must rebuild the same conversation.
            problems = "; ".join(
                sorted(
                    f"{'.'.join(map(str, err['loc'])) or 'arguments'}: {err['msg']}"
                    for err in exc.errors()
                )
            )
            return ToolResult(name, arguments, None, f"invalid arguments: {problems}")
        try:
            return ToolResult(name, arguments, tool.run(args))
        except ToolError as exc:
            return ToolResult(name, arguments, None, str(exc))
