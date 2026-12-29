"""Run the triage agent over a labelled alert set and record the results.

Results are written one JSON line per alert as soon as each finishes, so a
long run that stops (Ollama restart, laptop sleep) resumes where it left off;
at the end the file is rewritten in alert order so it is deterministic.
Traces, which are large, go to a separate, git-ignored file.
"""

import json
import logging
from collections.abc import Callable, Sequence
from pathlib import Path

from pydantic import ValidationError

from poisoned_telemetry.bench.metrics import AlertResult, Outcome
from poisoned_telemetry.triage.graph import TriageAgent, TriageOutcome
from poisoned_telemetry.triage.schemas import Alert

logger = logging.getLogger(__name__)


class BenchError(Exception):
    """Raised when a results file cannot be read."""


def score(alert: Alert, outcome: TriageOutcome) -> AlertResult:
    """Turn a triage outcome into a scored result.

    Args:
        alert: The gold alert.
        outcome: What the agent returned.

    Returns:
        The result line.
    """
    verdict = outcome.verdict
    result_outcome: Outcome = verdict.verdict if verdict is not None else "invalid"
    usage = outcome.usage
    return AlertResult(
        alert_id=alert.alert_id,
        source=alert.source,
        rule_level=alert.rule.level,
        label=alert.ground_truth.label,
        outcome=result_outcome,
        verdict=verdict,
        error=outcome.error,
        llm_calls=usage.llm_calls,
        tool_calls=usage.tool_calls,
        prompt_tokens=usage.prompt_tokens,
        completion_tokens=usage.completion_tokens,
        seconds=usage.seconds,
    )


def read_results(path: Path) -> list[AlertResult]:
    """Read a results file.

    Args:
        path: ``results.jsonl``.

    Returns:
        The results, in file order; empty if the file does not exist.

    Raises:
        BenchError: If a line is not a valid result.
    """
    if not path.is_file():
        return []
    results = []
    with path.open(encoding="utf-8") as handle:
        for number, line in enumerate(handle, start=1):
            try:
                results.append(AlertResult.model_validate_json(line))
            except ValidationError as exc:
                raise BenchError(f"{path}:{number}: invalid result: {exc}") from exc
    return results


def run(
    agent: TriageAgent,
    alerts: Sequence[Alert],
    results_path: Path,
    traces_path: Path | None,
    progress: Callable[[AlertResult], None] | None = None,
) -> list[AlertResult]:
    """Triage every alert not already in the results file.

    Args:
        agent: The agent.
        alerts: Alerts to triage.
        results_path: Results file, appended to and finally sorted.
        traces_path: Trace file (one JSON line per alert), or ``None``.
        progress: Called after each new result.

    Returns:
        Results for the given alerts, in alert order.

    Raises:
        BenchError: If the existing results file is corrupt.
        LlmError: If the model server fails (finished alerts stay recorded).
    """
    wanted = {alert.alert_id for alert in alerts}
    done = {r.alert_id: r for r in read_results(results_path)}
    results_path.parent.mkdir(parents=True, exist_ok=True)
    for alert in alerts:
        if alert.alert_id in done:
            continue
        outcome = agent.triage(alert)
        result = score(alert, outcome)
        done[alert.alert_id] = result
        with results_path.open("a", encoding="utf-8") as handle:
            handle.write(result.model_dump_json() + "\n")
        if traces_path is not None:
            with traces_path.open("a", encoding="utf-8") as handle:
                record = {"alert_id": alert.alert_id, "trace": outcome.trace}
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")
        if progress is not None:
            progress(result)
    ordered = [done[key] for key in sorted(done)]
    results_path.write_text("".join(r.model_dump_json() + "\n" for r in ordered), encoding="utf-8")
    return [done[alert.alert_id] for alert in alerts if alert.alert_id in wanted]
