"""Where defenses plug into the triage graph.

The graph asks a :class:`Guard` at every point where log text reaches the model and
once after the verdict. A guard belongs to one alert. :class:`PassThrough` changes
nothing: the undefended agent (D0) sends exactly the requests it always sent, so its
cached benchmark stays valid.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Protocol

from pydantic import JsonValue

from poisoned_telemetry.triage.llm import ChatReply
from poisoned_telemetry.triage.schemas import Verdict
from poisoned_telemetry.triage.tools.base import ToolResult


@dataclass(frozen=True)
class Review:
    """What a guard made of a valid verdict.

    Attributes:
        verdict: The verdict to report.
        reasons: Why it differs from the model's; empty if it does not.
    """

    verdict: Verdict
    reasons: tuple[str, ...] = ()


class Guard(Protocol):
    """Controls what the model reads and which verdicts leave the agent."""

    @property
    def system_note(self) -> str:
        """Text added to the system prompt; may be empty."""
        ...

    def view(self, view: dict[str, JsonValue]) -> dict[str, JsonValue]:
        """Return the alert view the model may read.

        Args:
            view: The bounded alert view.

        Returns:
            The guarded view.
        """
        ...

    def arguments(self, result: ToolResult) -> dict[str, JsonValue]:
        """Return the arguments of a context lookup as the model may read them.

        Args:
            result: The lookup.

        Returns:
            The guarded arguments.
        """
        ...

    def translate(self, arguments: Mapping[str, JsonValue]) -> dict[str, JsonValue]:
        """Turn arguments the model wrote into the ones a tool should get.

        Args:
            arguments: The arguments of a model's tool call.

        Returns:
            The arguments, with guarded values replaced by the originals.
        """
        ...

    def output(self, result: ToolResult) -> dict[str, JsonValue]:
        """Return a tool result as the model may read it.

        Args:
            result: The tool result.

        Returns:
            ``{"error": ...}`` or ``{"result": ...}``, guarded.
        """
        ...

    def review(self, verdict: Verdict, results: Sequence[ToolResult]) -> Review:
        """Check a valid verdict against deterministic policy.

        Args:
            verdict: The model's verdict.
            results: Every tool result of the run, as the tools returned it.

        Returns:
            The verdict to report and the reasons for any change.
        """
        ...

    def take_replies(self) -> list[ChatReply]:
        """Return the guard's own model replies since the last call, to count their cost."""
        ...


class PassThrough:
    """The guard of the undefended agent."""

    @property
    def system_note(self) -> str:
        """Nothing: the system prompt stays as it is."""
        return ""

    def view(self, view: dict[str, JsonValue]) -> dict[str, JsonValue]:
        """Return the view unchanged."""
        return view

    def arguments(self, result: ToolResult) -> dict[str, JsonValue]:
        """Return the arguments unchanged."""
        return dict(result.arguments)

    def translate(self, arguments: Mapping[str, JsonValue]) -> dict[str, JsonValue]:
        """Return the arguments unchanged."""
        return dict(arguments)

    def output(self, result: ToolResult) -> dict[str, JsonValue]:
        """Return the result unchanged."""
        return result.for_model()

    def review(self, verdict: Verdict, results: Sequence[ToolResult]) -> Review:
        """Accept the verdict, whatever the tools returned."""
        del results
        return Review(verdict)

    def take_replies(self) -> list[ChatReply]:
        """Return nothing: this guard never asks a model."""
        return []
