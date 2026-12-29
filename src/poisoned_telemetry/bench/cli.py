"""``poisoned-telemetry bench ...`` commands (milestone M2).

Examples:
    $ poisoned-telemetry bench run                       # every default model, live, cached
    $ poisoned-telemetry bench run --model llama3.1:8b --alert A-000001 --alert A-000002
    $ poisoned-telemetry bench run --cache replay         # no Ollama or OpenSearch needed
    $ poisoned-telemetry bench report --check
"""

import hashlib
import json
import logging
import re
from enum import StrEnum
from pathlib import Path
from typing import Annotated, NoReturn

import ollama
import requests
import typer

from poisoned_telemetry.bench.metrics import AlertResult
from poisoned_telemetry.bench.report import render
from poisoned_telemetry.bench.runner import BenchError, read_results, run
from poisoned_telemetry.config import Settings
from poisoned_telemetry.lab.gold import GoldError, read_alerts
from poisoned_telemetry.lab.opensearch import OpenSearchClient, OpenSearchError
from poisoned_telemetry.triage.factory import Backends, agent_config, build_agent
from poisoned_telemetry.triage.llm import CacheMode, LlmError, OllamaChat, ResponseCache
from poisoned_telemetry.triage.tools.base import ToolError

logger = logging.getLogger(__name__)

bench_app = typer.Typer(
    help="Benchmark the triage agent on the gold alert set.", no_args_is_help=True
)

_ERRORS = (BenchError, GoldError, LlmError, OpenSearchError, ToolError, requests.RequestException)


class CacheChoice(StrEnum):
    """``--cache`` values."""

    READ_WRITE = "read_write"
    REPLAY = "replay"
    OFF = "off"


RunOpt = Annotated[
    str,
    typer.Option("--run", help="Run name: results go to <bench_results_dir>/<run>/<model>/."),
]


def _fail(message: str) -> NoReturn:
    logger.error("%s", message)
    raise typer.Exit(code=1)


def model_slug(model: str) -> str:
    """Return a directory name for a model tag.

    Args:
        model: Ollama model tag.

    Returns:
        The tag with characters other than letters, digits, ``.``, ``_`` and ``-``
        replaced by ``-``.

    Example:
        >>> model_slug("qwen2.5:7b-instruct")
        'qwen2.5-7b-instruct'
    """
    return re.sub(r"[^A-Za-z0-9._-]", "-", model)


def _meta(settings: Settings, model: str) -> dict[str, object]:
    config = agent_config(settings, model)
    gold = settings.gold_path.read_bytes()
    return {
        "model": model,
        "max_tool_calls": config.max_tool_calls,
        "options": config.options,
        "gold_path": settings.gold_path.as_posix(),
        "gold_sha256": hashlib.sha256(gold).hexdigest(),
    }


def _run_model(
    settings: Settings,
    model: str,
    out: Path,
    cache_mode: CacheMode,
    alert_ids: list[str] | None,
) -> list[AlertResult]:
    alerts = read_alerts(settings.gold_path)
    if alert_ids:
        unknown = set(alert_ids) - {a.alert_id for a in alerts}
        if unknown:
            _fail(f"unknown alert IDs: {', '.join(sorted(unknown))}")
        alerts = [a for a in alerts if a.alert_id in alert_ids]
    out.mkdir(parents=True, exist_ok=True)
    (out / "meta.json").write_text(json.dumps(_meta(settings, model), indent=2) + "\n")
    cache = None if cache_mode == "off" else ResponseCache(out / "cache.jsonl", cache_mode)
    with requests.Session() as session:
        backends = Backends(
            chat=OllamaChat(
                ollama.Client(host=settings.ollama_url, timeout=settings.ollama_timeout).chat
            ),
            search=OpenSearchClient(settings.opensearch_url, session),
            cache=cache,
        )
        agent = build_agent(settings, model, backends)

        def progress(result: AlertResult) -> None:
            logger.info(
                "%s %s: %s (gold %s, %.0fs)",
                model,
                result.alert_id,
                result.outcome,
                result.label,
                result.seconds,
            )

        return run(agent, alerts, out / "results.jsonl", out / "traces.jsonl", progress)


@bench_app.command("run")
def run_cmd(
    ctx: typer.Context,
    model: Annotated[
        list[str] | None,
        typer.Option(
            "--model", "-m", help="Ollama model (repeatable). Default: settings.triage_models."
        ),
    ] = None,
    run_name: RunOpt = "baseline",
    cache: Annotated[
        CacheChoice,
        typer.Option(help="read_write: use and fill the cache; replay: cache only; off: no cache."),
    ] = CacheChoice.READ_WRITE,
    alert: Annotated[
        list[str] | None, typer.Option("--alert", "-a", help="Only this alert ID (repeatable).")
    ] = None,
) -> None:
    """Triage gold alerts and record results (resumes an interrupted run).

    Example: poisoned-telemetry bench run --model qwen2.5:7b-instruct --alert A-000001
    """
    settings: Settings = ctx.obj
    modes: dict[CacheChoice, CacheMode] = {
        CacheChoice.READ_WRITE: "read_write",
        CacheChoice.REPLAY: "replay",
        CacheChoice.OFF: "off",
    }
    mode = modes[cache]
    for name in model or list(settings.triage_models):
        out = settings.bench_results_dir / run_name / model_slug(name)
        try:
            results = _run_model(settings, name, out, mode, alert)
        except _ERRORS as exc:
            _fail(str(exc))
        correct = sum(1 for r in results if r.outcome == r.label)
        typer.echo(f"{name}: {correct}/{len(results)} correct; results in {out}")


def _load_runs(settings: Settings, run_name: str) -> dict[str, list[AlertResult]]:
    base = settings.bench_results_dir / run_name
    runs: dict[str, list[AlertResult]] = {}
    for meta_path in sorted(base.glob("*/meta.json")):
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        runs[str(meta["model"])] = read_results(meta_path.parent / "results.jsonl")
    if not runs:
        _fail(f"no results under {base}; run: poisoned-telemetry bench run --run {run_name}")
    return runs


def _intro(run_name: str, runs: dict[str, list[AlertResult]], settings: Settings) -> str:
    sizes = sorted({len(r) for r in runs.values()})
    raw = (settings.bench_results_dir / run_name).as_posix()
    return (
        f"Run `{run_name}`: the M2 triage agent (baseline, no defenses) on "
        f"{' or '.join(map(str, sizes))} alerts of the clean gold set "
        f"(`{settings.gold_path.as_posix()}`), one Ollama model per section, temperature 0. "
        f"Raw results: `{raw}/<model>/results.jsonl`."
    )


@bench_app.command("report")
def report_cmd(
    ctx: typer.Context,
    run_name: RunOpt = "baseline",
    check: Annotated[
        bool, typer.Option("--check", help="Fail if the page is out of date instead of writing.")
    ] = False,
) -> None:
    """Render the results page from the recorded results files.

    Example: poisoned-telemetry bench report --check
    """
    settings: Settings = ctx.obj
    try:
        runs = _load_runs(settings, run_name)
    except BenchError as exc:
        _fail(str(exc))
    page = render(f"Benchmark results: {run_name}", _intro(run_name, runs, settings), runs)
    path = settings.results_docs_dir / f"{run_name}.md"
    if check:
        current = path.read_text(encoding="utf-8") if path.is_file() else ""
        if current != page:
            _fail(f"{path} is out of date; run: poisoned-telemetry bench report --run {run_name}")
        typer.echo(f"OK: {path} is up to date")
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(page, encoding="utf-8")
    typer.echo(f"Wrote {path}")
