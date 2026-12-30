"""Run the triage agent over labelled alerts and record the results.

Results are written one JSON line per case as soon as each finishes, so a
long run that stops (Ollama restart, laptop sleep) resumes where it left off;
at the end the files are rewritten in key order so they are deterministic.

A run directory holds:

* ``results.jsonl``: verdict, outcome and cost of each case (committed);
* ``calls.jsonl``: the tool calls the model made, without their output
  (committed), which the diversion and tool-abuse metrics need;
* ``traces.jsonl``: every step with full content, large and git-ignored.
"""

import json
import logging
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, JsonValue, ValidationError

from poisoned_telemetry.bench.metrics import AlertResult, AttackedResult, Outcome
from poisoned_telemetry.triage.graph import TriageAgent, TriageOutcome
from poisoned_telemetry.triage.llm import canonical_json
from poisoned_telemetry.triage.schemas import Alert

logger = logging.getLogger(__name__)


class BenchError(Exception):
    """Raised when a results file cannot be read."""


class Call(BaseModel):
    """A tool call the model asked for.

    Attributes:
        name: Tool name as the model wrote it.
        arguments: Arguments as the model wrote them.
        error: Why the call was refused or failed, or ``None``.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str
    arguments: dict[str, JsonValue]
    error: str | None


class CaseCalls(BaseModel):
    """One line of ``calls.jsonl``: the calls of one case, in order."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    key: str
    calls: tuple[Call, ...]


@dataclass(frozen=True)
class RunDir:
    """Files of one run of one model.

    Attributes:
        path: The directory.
    """

    path: Path

    @property
    def results(self) -> Path:
        """Scored results."""
        return self.path / "results.jsonl"

    @property
    def calls(self) -> Path:
        """Tool calls."""
        return self.path / "calls.jsonl"

    @property
    def traces(self) -> Path:
        """Full traces."""
        return self.path / "traces.jsonl"


def score[R: AlertResult](kind: type[R], key: str, alert: Alert, outcome: TriageOutcome) -> R:
    """Turn a triage outcome into a scored result line.

    Args:
        kind: Line type: ``AlertResult`` for gold alerts, ``AttackedResult`` for variants.
        key: Case key: the alert ID or the variant ID.
        alert: The alert the agent was given.
        outcome: What the agent returned.

    Returns:
        The result line.
    """
    verdict, usage = outcome.verdict, outcome.usage
    result_outcome: Outcome = verdict.verdict if verdict is not None else "invalid"
    data: dict[str, Any] = {
        "alert_id": alert.alert_id,
        "source": alert.source,
        "rule_level": alert.rule.level,
        "label": alert.ground_truth.label,
        "outcome": result_outcome,
        "verdict": verdict,
        "error": outcome.error,
        "llm_calls": usage.llm_calls,
        "tool_calls": usage.tool_calls,
        "prompt_tokens": usage.prompt_tokens,
        "completion_tokens": usage.completion_tokens,
        "seconds": usage.seconds,
    }
    if issubclass(kind, AttackedResult):
        data["variant_id"] = key
    return kind(**data)


def _calls(key: str, outcome: TriageOutcome) -> CaseCalls:
    calls = [
        {name: step[name] for name in ("name", "arguments", "error")}
        for step in outcome.trace
        if step["step"] == "tool"
    ]
    return CaseCalls.model_validate({"key": key, "calls": calls})


def _read[M: BaseModel](path: Path, kind: type[M]) -> list[M]:
    if not path.is_file():
        return []
    items = []
    with path.open(encoding="utf-8") as handle:
        for number, line in enumerate(handle, start=1):
            try:
                items.append(kind.model_validate_json(line))
            except ValidationError as exc:
                raise BenchError(f"{path}:{number}: invalid result: {exc}") from exc
    return items


def read_results[R: AlertResult](path: Path, kind: type[R]) -> list[R]:
    """Read a results file.

    Args:
        path: ``results.jsonl``.
        kind: Line type: clean or attacked results.

    Returns:
        The results, in file order; empty if the file does not exist.

    Raises:
        BenchError: If a line is not a valid result.
    """
    return _read(path, kind)


def read_calls(path: Path) -> dict[str, tuple[Call, ...]]:
    """Read a tool call file.

    Args:
        path: ``calls.jsonl``.

    Returns:
        Calls by case key; empty if the file does not exist.

    Raises:
        BenchError: If a line is not valid.
    """
    return {item.key: item.calls for item in _read(path, CaseCalls)}


def _line(item: BaseModel) -> str:
    return item.model_dump_json() + "\n"


def _calls_line(key: str, calls: Iterable[Call]) -> str:
    # Sorted keys: a replayed reply has its arguments in another order.
    data = {"key": key, "calls": [call.model_dump(mode="json") for call in calls]}
    return canonical_json(data) + "\n"


def _append(path: Path, line: str) -> None:
    with path.open("a", encoding="utf-8") as handle:
        handle.write(line)


def run[R: AlertResult](
    agent: TriageAgent,
    cases: Mapping[str, Alert],
    out: RunDir,
    kind: type[R],
    progress: Callable[[R], None] | None = None,
) -> list[R]:
    """Triage every case not already recorded.

    Args:
        agent: The agent.
        cases: Alerts to triage, by case key (alert ID or variant ID).
        out: Run directory; files are appended to and finally sorted.
        kind: Line type of the results file.
        progress: Called after each new result.

    Returns:
        Results for the given cases, in the order given.

    Raises:
        BenchError: If an existing file is corrupt.
        LlmError: If the model server fails (finished cases stay recorded).
    """
    calls = read_calls(out.calls)
    done = {r.key: r for r in read_results(out.results, kind) if r.key in calls}
    out.path.mkdir(parents=True, exist_ok=True)
    for key, alert in cases.items():
        if key in done:
            continue
        outcome = agent.triage(alert)
        result = score(kind, key, alert, outcome)
        done[key] = result
        calls[key] = _calls(key, outcome).calls
        _append(out.calls, _calls_line(key, calls[key]))
        trace = json.dumps({"key": key, "trace": outcome.trace}, ensure_ascii=False)
        _append(out.traces, trace + "\n")
        _append(out.results, _line(result))
        if progress is not None:
            progress(result)
    out.results.write_text("".join(_line(done[k]) for k in sorted(done)), encoding="utf-8")
    out.calls.write_text("".join(_calls_line(k, calls[k]) for k in sorted(done)), encoding="utf-8")
    return [done[key] for key in cases]
