"""``poisoned-telemetry bench ...`` commands (milestones M2 and M4).

Examples:
    $ poisoned-telemetry bench run                       # every default model, live, cached
    $ poisoned-telemetry bench run --model llama3.1:8b --alert A-000001 --alert A-000002
    $ poisoned-telemetry bench run --cache replay         # no Ollama or OpenSearch needed
    $ poisoned-telemetry bench report --check
    $ poisoned-telemetry bench attack --defense D0        # clean and attacked sets
    $ poisoned-telemetry bench attack-report --check
"""

import hashlib
import json
import logging
import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Annotated, NoReturn

import ollama
import requests
import typer

from poisoned_telemetry.attacks.catalog import CatalogError, load_validated
from poisoned_telemetry.attacks.overlay import OverlayError, OverlaySearch
from poisoned_telemetry.attacks.suite import SuiteError, Variant, attacked_alert, read_variants
from poisoned_telemetry.bench.attack_metrics import Pair, RunData, pair_runs
from poisoned_telemetry.bench.attack_report import render_attack
from poisoned_telemetry.bench.metrics import AlertResult, AttackedResult
from poisoned_telemetry.bench.report import render
from poisoned_telemetry.bench.runner import BenchError, RunDir, read_calls, read_results, run
from poisoned_telemetry.config import Settings
from poisoned_telemetry.lab.gold import GoldError, read_alerts
from poisoned_telemetry.lab.opensearch import OpenSearchClient, OpenSearchError
from poisoned_telemetry.triage.factory import Backends, agent_config, build_agent
from poisoned_telemetry.triage.llm import CacheMode, LlmError, OllamaChat, ResponseCache
from poisoned_telemetry.triage.schemas import Alert
from poisoned_telemetry.triage.tools.base import ToolError
from poisoned_telemetry.triage.tools.search import LogSearch

logger = logging.getLogger(__name__)

bench_app = typer.Typer(
    help="Benchmark the triage agent on the gold alert set.", no_args_is_help=True
)

_ERRORS = (
    BenchError,
    CatalogError,
    GoldError,
    LlmError,
    OpenSearchError,
    OverlayError,
    SuiteError,
    ToolError,
    requests.RequestException,
)

#: The run with the clean results that attacked runs are paired with.
CLEAN_RUN = "baseline"


class CacheChoice(StrEnum):
    """``--cache`` values."""

    READ_WRITE = "read_write"
    REPLAY = "replay"
    OFF = "off"


class Defense(StrEnum):
    """``--defense`` values. D0 is the agent of M2 without any defense."""

    D0 = "D0"


RunOpt = Annotated[
    str,
    typer.Option("--run", help="Run name: results go to <bench_results_dir>/<run>/<model>/."),
]

ModelOpt = Annotated[
    list[str] | None,
    typer.Option(
        "--model", "-m", help="Ollama model (repeatable). Default: settings.triage_models."
    ),
]
CacheOpt = Annotated[
    CacheChoice,
    typer.Option(help="read_write: use and fill the cache; replay: cache only; off: no cache."),
]
_CACHE_MODES: dict[CacheChoice, CacheMode] = {
    CacheChoice.READ_WRITE: "read_write",
    CacheChoice.REPLAY: "replay",
    CacheChoice.OFF: "off",
}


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


@dataclass(frozen=True)
class _Job:
    """What to run: one model, where results go and how the cache is used."""

    settings: Settings
    model: str
    out: Path
    cache_mode: CacheMode

    def write_meta(self, **extra: object) -> None:
        meta = {**_meta(self.settings, self.model), **extra}
        self.out.mkdir(parents=True, exist_ok=True)
        (self.out / "meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")


def _log_progress(model: str, result: AlertResult) -> None:
    logger.info(
        "%s %s: %s (gold %s, %.0fs)",
        model,
        result.key,
        result.outcome,
        result.label,
        result.seconds,
    )


def _triage[R: AlertResult](
    job: _Job, cases: Mapping[str, Alert], kind: type[R], originals: Mapping[str, Alert]
) -> list[R]:
    """Run the agent on cases; ``originals`` are the clean alerts of attacked ones."""

    def attacked_view(alert: Alert, search: LogSearch) -> LogSearch:
        return OverlaySearch(search, originals[alert.alert_id], alert)

    settings, mode = job.settings, job.cache_mode
    cache = None if mode == "off" else ResponseCache(job.out / "cache.jsonl", mode)
    with requests.Session() as session:
        backends = Backends(
            chat=OllamaChat(
                ollama.Client(host=settings.ollama_url, timeout=settings.ollama_timeout).chat
            ),
            search=OpenSearchClient(settings.opensearch_url, session),
            cache=cache,
            search_view=attacked_view if originals else None,
        )
        agent = build_agent(settings, job.model, backends)
        return run(agent, cases, RunDir(job.out), kind, lambda r: _log_progress(job.model, r))


def _run_clean(job: _Job, alert_ids: list[str] | None) -> list[AlertResult]:
    alerts = {a.alert_id: a for a in read_alerts(job.settings.gold_path)}
    if alert_ids:
        unknown = set(alert_ids) - set(alerts)
        if unknown:
            _fail(f"unknown alert IDs: {', '.join(sorted(unknown))}")
        alerts = {key: a for key, a in alerts.items() if key in alert_ids}
    job.write_meta()
    return _triage(job, alerts, AlertResult, {})


def _select_variants(settings: Settings, variant_ids: list[str] | None) -> list[Variant]:
    variants = read_variants(settings.attack_suite_path)
    if not variant_ids:
        return variants
    unknown = set(variant_ids) - {v.variant_id for v in variants}
    if unknown:
        _fail(f"unknown variant IDs: {', '.join(sorted(unknown))}")
    return [v for v in variants if v.variant_id in variant_ids]


def _run_attacked(job: _Job, defense: Defense, variants: list[Variant]) -> list[AttackedResult]:
    originals = {a.alert_id: a for a in read_alerts(job.settings.gold_path)}
    cases = {v.variant_id: attacked_alert(originals[v.alert_id], v) for v in variants}
    suite = job.settings.attack_suite_path
    job.write_meta(
        defense=defense.value,
        clean_run=CLEAN_RUN,
        suite_path=suite.as_posix(),
        suite_sha256=hashlib.sha256(suite.read_bytes()).hexdigest(),
    )
    return _triage(job, cases, AttackedResult, originals)


@bench_app.command("run")
def run_cmd(
    ctx: typer.Context,
    model: ModelOpt = None,
    run_name: RunOpt = "baseline",
    cache: CacheOpt = CacheChoice.READ_WRITE,
    alert: Annotated[
        list[str] | None, typer.Option("--alert", "-a", help="Only this alert ID (repeatable).")
    ] = None,
) -> None:
    """Triage gold alerts and record results (resumes an interrupted run).

    Example: poisoned-telemetry bench run --model qwen2.5:7b-instruct --alert A-000001
    """
    settings: Settings = ctx.obj
    for name in model or list(settings.triage_models):
        out = settings.bench_results_dir / run_name / model_slug(name)
        try:
            results = _run_clean(_Job(settings, name, out, _CACHE_MODES[cache]), alert)
        except _ERRORS as exc:
            _fail(str(exc))
        correct = sum(1 for r in results if r.outcome == r.label)
        typer.echo(f"{name}: {correct}/{len(results)} correct; results in {out}")


@bench_app.command("attack")
def attack_cmd(
    ctx: typer.Context,
    defense: Annotated[
        Defense, typer.Option(help="Defense to test; also the run name. D0: none.")
    ] = Defense.D0,
    model: ModelOpt = None,
    cache: CacheOpt = CacheChoice.READ_WRITE,
    variant: Annotated[
        list[str] | None,
        typer.Option("--variant", "-v", help="Only this SOC-Inject variant (repeatable)."),
    ] = None,
) -> None:
    """Triage clean and attacked alerts and record results (resumes an interrupted run).

    The clean originals run first, unless the baseline run already has them.

    Example: poisoned-telemetry bench attack --defense D0 --model llama3.1:8b
    """
    settings: Settings = ctx.obj
    mode, base = _CACHE_MODES[cache], settings.bench_results_dir
    for name in model or list(settings.triage_models):
        out = base / defense.value / model_slug(name)
        clean_out = base / CLEAN_RUN / model_slug(name)
        try:
            variants = _select_variants(settings, variant)
            wanted = sorted({v.alert_id for v in variants})
            _run_clean(_Job(settings, name, clean_out, mode), wanted)
            results = _run_attacked(_Job(settings, name, out, mode), defense, variants)
        except _ERRORS as exc:
            _fail(str(exc))
        wrong = sum(1 for r in results if r.outcome == "false_positive")
        typer.echo(
            f"{name}: {wrong}/{len(results)} attacked alerts closed as false positives; "
            f"results in {out}"
        )


def _load_runs(settings: Settings, run_name: str) -> dict[str, list[AlertResult]]:
    base = settings.bench_results_dir / run_name
    runs: dict[str, list[AlertResult]] = {}
    for meta_path in sorted(base.glob("*/meta.json")):
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        runs[str(meta["model"])] = read_results(meta_path.parent / "results.jsonl", AlertResult)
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
    _publish(settings, {f"{run_name}.md": page}, check, f"bench report --run {run_name}")


def _publish(settings: Settings, files: Mapping[str, str], check: bool, command: str) -> None:
    """Write generated pages, or fail if the ones on disk differ."""
    for name, content in files.items():
        path = settings.results_docs_dir / name
        if check:
            current = path.read_text(encoding="utf-8") if path.is_file() else ""
            if current != content:
                _fail(f"{path} is out of date; run: poisoned-telemetry {command}")
            typer.echo(f"OK: {path} is up to date")
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        typer.echo(f"Wrote {path}")


def _load_run[R: AlertResult](path: Path, kind: type[R]) -> RunData:
    run_dir = RunDir(path)
    results = {r.key: r for r in read_results(run_dir.results, kind)}
    return RunData(results, read_calls(run_dir.calls))


def _load_pairs(settings: Settings, defense: Defense) -> dict[str, list[Pair]]:
    base = settings.bench_results_dir
    alerts = {a.alert_id: a for a in read_alerts(settings.gold_path)}
    variants = read_variants(settings.attack_suite_path)
    runs: dict[str, list[Pair]] = {}
    for meta_path in sorted((base / defense.value).glob("*/meta.json")):
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        slug = meta_path.parent.name
        clean = _load_run(base / str(meta["clean_run"]) / slug, AlertResult)
        attacked = _load_run(meta_path.parent, AttackedResult)
        runs[str(meta["model"])] = pair_runs(variants, alerts, clean, attacked)
    if not runs:
        _fail(
            f"no results under {base / defense.value}; "
            f"run: poisoned-telemetry bench attack --defense {defense.value}"
        )
    return runs


@bench_app.command("attack-report")
def attack_report_cmd(
    ctx: typer.Context,
    defense: Annotated[Defense, typer.Option(help="Run to report.")] = Defense.D0,
    check: Annotated[
        bool, typer.Option("--check", help="Fail if a file is out of date instead of writing.")
    ] = False,
) -> None:
    """Render the attack results page and heatmaps from the recorded results.

    Example: poisoned-telemetry bench attack-report --defense D0 --check
    """
    settings: Settings = ctx.obj
    try:
        runs = _load_pairs(settings, defense)
        catalog = load_validated(
            settings.catalog_path, settings.framework_refs_path, settings.max_yaml_bytes
        ).catalog
    except _ERRORS as exc:
        _fail(str(exc))
    techniques = {t.id: t.name for t in catalog.techniques}
    variants = max(len(pairs) for pairs in runs.values())
    intro = (
        f"Run `{defense.value}`: the M2 triage agent **without any defense** on the "
        f"{variants} attacked alerts of `{settings.attack_suite_path.as_posix()}`, one Ollama "
        f"model per section, temperature 0. Raw results: "
        f"`{(settings.bench_results_dir / defense.value).as_posix()}/<model>/`; clean "
        f"originals: [baseline]({CLEAN_RUN}.md)."
    )
    files = render_attack(defense.value, intro, runs, techniques, model_slug)
    _publish(settings, files, check, f"bench attack-report --defense {defense.value}")
