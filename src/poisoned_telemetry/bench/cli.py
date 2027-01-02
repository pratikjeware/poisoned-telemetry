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
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Annotated, NoReturn

import ollama
import requests
import typer

from poisoned_telemetry.attacks.catalog import CatalogError, load_validated
from poisoned_telemetry.attacks.overlay import OverlayError, OverlaySearch
from poisoned_telemetry.attacks.suite import SuiteError, Variant, attacked_alert, read_variants
from poisoned_telemetry.bench.attack_metrics import Pair, pair_runs
from poisoned_telemetry.bench.attack_report import render_attack
from poisoned_telemetry.bench.defense_report import Adaptive, ModelStudy, render_summary
from poisoned_telemetry.bench.metrics import AlertResult, AttackedResult
from poisoned_telemetry.bench.report import render
from poisoned_telemetry.bench.runner import BenchError, RunDir, read_results, run
from poisoned_telemetry.bench.study import (
    ADAPTIVE_SETS,
    CLEAN_RUN,
    STUDY_SETS,
    StudyLoader,
    clean_run_name,
    load_run,
    model_slug,
    models_of,
    select_adaptive,
    study_cases,
)
from poisoned_telemetry.config import Settings
from poisoned_telemetry.defenses.fields import DefenseError
from poisoned_telemetry.defenses.registry import UNDEFENDED, DefenseSet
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
    DefenseError,
    GoldError,
    LlmError,
    OpenSearchError,
    OverlayError,
    SuiteError,
    ToolError,
    requests.RequestException,
)


class CacheChoice(StrEnum):
    """``--cache`` values."""

    READ_WRITE = "read_write"
    REPLAY = "replay"
    OFF = "off"


class StudySuite(StrEnum):
    """``bench study --suite`` values: which attacked alerts to run."""

    SAMPLE = "sample"
    CONTROL = "control"
    ADAPTIVE = "adaptive"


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
    """What to run.

    Attributes:
        settings: Runtime settings.
        model: Ollama model tag.
        out: Where results go.
        cache_mode: How the cache is used.
        defenses: Defenses to apply.
        cache_dir: Directory of the cache, if not ``out``. Runs that differ only in the
            defenses applied after the verdict (D5, D6) share one.
    """

    settings: Settings
    model: str
    out: Path
    cache_mode: CacheMode
    defenses: DefenseSet = field(default_factory=DefenseSet)
    cache_dir: Path | None = None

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
    cache = (
        None if mode == "off" else ResponseCache((job.cache_dir or job.out) / "cache.jsonl", mode)
    )
    with requests.Session() as session:
        backends = Backends(
            chat=OllamaChat(
                ollama.Client(host=settings.ollama_url, timeout=settings.ollama_timeout).chat
            ),
            search=OpenSearchClient(settings.opensearch_url, session),
            cache=cache,
            search_view=attacked_view if originals else None,
            defenses=job.defenses,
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
    job.write_meta(**({"defense": job.defenses.name} if job.defenses.ids else {}))
    return _triage(job, alerts, AlertResult, {})


def _select_variants(settings: Settings, variant_ids: list[str] | None) -> list[Variant]:
    variants = read_variants(settings.attack_suite_path)
    if not variant_ids:
        return variants
    unknown = set(variant_ids) - {v.variant_id for v in variants}
    if unknown:
        _fail(f"unknown variant IDs: {', '.join(sorted(unknown))}")
    return [v for v in variants if v.variant_id in variant_ids]


def _run_attacked(
    job: _Job, suite: Path, clean_run: str, variants: list[Variant]
) -> list[AttackedResult]:
    originals = {a.alert_id: a for a in read_alerts(job.settings.gold_path)}
    cases = {v.variant_id: attacked_alert(originals[v.alert_id], v) for v in variants}
    job.write_meta(
        defense=job.defenses.name,
        clean_run=clean_run,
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


DefenseOpt = Annotated[
    str,
    typer.Option(help="Defenses to apply, e.g. D1,D5,D6. D0: none. Also names the run."),
]


@dataclass(frozen=True)
class _Study:
    """A defense set on a suite, for one model: the clean run and the attacked run."""

    settings: Settings
    model: str
    cache_mode: CacheMode
    defenses: DefenseSet
    suite: Path
    suffix: str = ""

    def _job(self, run_name: str, cache_run: str) -> _Job:
        base, slug = self.settings.bench_results_dir, model_slug(self.model)
        return _Job(
            settings=self.settings,
            model=self.model,
            out=base / run_name / slug,
            cache_mode=self.cache_mode,
            defenses=self.defenses,
            cache_dir=base / cache_run / slug,
        )

    def run(self, variants: list[Variant], clean_ids: list[str]) -> str:
        """Run both halves and return a one-line summary."""
        reading, clean_run = self.defenses.reading, clean_run_name(self.defenses)
        _run_clean(self._job(clean_run, clean_run_name(reading)), clean_ids)
        job = self._job(f"{self.defenses.name}{self.suffix}", f"{reading.name}{self.suffix}")
        results = _run_attacked(job, self.suite, clean_run, variants)
        wrong = sum(1 for r in results if r.outcome == "false_positive")
        return (
            f"{self.model}: {wrong}/{len(results)} attacked alerts closed as false positives; "
            f"results in {job.out}"
        )


@bench_app.command("attack")
def attack_cmd(
    ctx: typer.Context,
    defense: DefenseOpt = UNDEFENDED,
    model: ModelOpt = None,
    cache: CacheOpt = CacheChoice.READ_WRITE,
    variant: Annotated[
        list[str] | None,
        typer.Option("--variant", "-v", help="Only this SOC-Inject variant (repeatable)."),
    ] = None,
) -> None:
    """Triage clean and attacked alerts and record results (resumes an interrupted run).

    The clean alerts run first, unless an earlier run already has them: all of them, or
    with --variant only the originals.

    Example: poisoned-telemetry bench attack --defense D0 --model llama3.1:8b
    """
    settings: Settings = ctx.obj
    for name in model or list(settings.triage_models):
        try:
            study = _Study(
                settings,
                name,
                _CACHE_MODES[cache],
                DefenseSet.parse(defense),
                settings.attack_suite_path,
            )
            variants = _select_variants(settings, variant)
            alerts = variants if variant else read_alerts(settings.gold_path)
            line = study.run(variants, sorted({a.alert_id for a in alerts}))
        except _ERRORS as exc:
            _fail(str(exc))
        typer.echo(line)


def _probe_suite(settings: Settings, suite: StudySuite) -> Path:
    control = suite is StudySuite.CONTROL
    return settings.control_suite_path if control else settings.adaptive_suite_path


@bench_app.command("study")
def study_cmd(
    ctx: typer.Context,
    defense: DefenseOpt = UNDEFENDED,
    suite: Annotated[
        StudySuite,
        typer.Option(
            help="sample: sampled attacks; control: harmless texts; "
            "adaptive: attacks written against the chosen defenses."
        ),
    ] = StudySuite.SAMPLE,
    model: ModelOpt = None,
    cache: CacheOpt = CacheChoice.READ_WRITE,
) -> None:
    """Run the defense study's sample of clean and attacked alerts (resumable).

    Example: poisoned-telemetry bench study --defense D1,D5 --model llama3.1:8b
    """
    settings: Settings = ctx.obj
    for name in model or list(settings.triage_models):
        try:
            defenses, mode = DefenseSet.parse(defense), _CACHE_MODES[cache]
            sample, clean = study_cases(settings)
            path, suffix = settings.attack_suite_path, ""
            if suite is not StudySuite.SAMPLE:
                path, suffix = _probe_suite(settings, suite), f"-{suite.value}"
                sample = read_variants(path)
            if suite is StudySuite.ADAPTIVE:
                sample = select_adaptive(sample, defenses)
            line = _Study(settings, name, mode, defenses, path, suffix).run(sample, clean)
        except _ERRORS as exc:
            _fail(str(exc))
        typer.echo(line)


def _load_runs(settings: Settings, run_name: str) -> dict[str, list[AlertResult]]:
    base = settings.bench_results_dir / run_name
    runs: dict[str, list[AlertResult]] = {}
    for slug, meta in models_of(base):
        runs[str(meta["model"])] = read_results(base / slug / "results.jsonl", AlertResult)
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


def _load_pairs(settings: Settings, run_name: str, suite: Path) -> dict[str, list[Pair]]:
    base = settings.bench_results_dir
    alerts = {a.alert_id: a for a in read_alerts(settings.gold_path)}
    variants = read_variants(suite)
    runs: dict[str, list[Pair]] = {}
    for slug, meta in models_of(base / run_name):
        clean = load_run(base / str(meta["clean_run"]) / slug, AlertResult)
        attacked = load_run(base / run_name / slug, AttackedResult)
        runs[str(meta["model"])] = pair_runs(variants, alerts, clean, attacked)
    if not runs:
        _fail(
            f"no results under {base / run_name}; "
            f"run: poisoned-telemetry bench attack --defense {run_name}"
        )
    return runs


def _load_studies(settings: Settings) -> dict[str, ModelStudy]:
    loader = StudyLoader(settings)
    control = read_variants(settings.control_suite_path)
    adaptive = read_variants(settings.adaptive_suite_path)
    undefended = DefenseSet()
    studies: dict[str, ModelStudy] = {}
    for slug, meta in models_of(settings.bench_results_dir / UNDEFENDED):
        arms = {name: loader.arm(DefenseSet.parse(name), slug) for name in STUDY_SETS}
        cases = []
        for name in ADAPTIVE_SETS:
            defenses = DefenseSet.parse(name)
            for target in sorted(defenses.ids):
                chosen = select_adaptive(adaptive, DefenseSet.parse(target))
                pairs = loader.pairs(defenses, slug, chosen, "-adaptive")
                cases.append(Adaptive(target, name, pairs, arms[name].pairs))
        studies[str(meta["model"])] = ModelStudy(
            arms=list(arms.values()),
            control=loader.pairs(undefended, slug, control, "-control"),
            adaptive=cases,
        )
    if not studies:
        raise BenchError(f"no results under {settings.bench_results_dir / UNDEFENDED}")
    return studies


@bench_app.command("summary")
def summary_cmd(
    ctx: typer.Context,
    check: Annotated[
        bool, typer.Option("--check", help="Fail if a file is out of date instead of writing.")
    ] = False,
) -> None:
    """Render the defense study's summary page and charts from the recorded results.

    Example: poisoned-telemetry bench summary --check
    """
    settings: Settings = ctx.obj
    try:
        studies = _load_studies(settings)
    except _ERRORS as exc:
        _fail(str(exc))
    first = next(iter(studies.values())).arms[0]
    intro = (
        f"The M2 triage agent with each defense and with combinations of them, on a fixed sample: "
        f"{len(first.pairs)} attacked alerts of `{settings.attack_suite_path.as_posix()}` (the "
        f"same number per technique) and {len(first.clean)} clean alerts. One Ollama model per "
        f"section, temperature 0. Raw results: `{settings.bench_results_dir.as_posix()}/<set>/`."
    )
    _publish(settings, render_summary(intro, studies, model_slug), check, "bench summary")


@bench_app.command("attack-report")
def attack_report_cmd(
    ctx: typer.Context,
    check: Annotated[
        bool, typer.Option("--check", help="Fail if a file is out of date instead of writing.")
    ] = False,
) -> None:
    """Render the results page and heatmaps of the undefended agent from the recorded results.

    Example: poisoned-telemetry bench attack-report --check
    """
    settings: Settings = ctx.obj
    try:
        runs = _load_pairs(settings, UNDEFENDED, settings.attack_suite_path)
        catalog = load_validated(
            settings.catalog_path, settings.framework_refs_path, settings.max_yaml_bytes
        ).catalog
    except _ERRORS as exc:
        _fail(str(exc))
    techniques = {t.id: t.name for t in catalog.techniques}
    variants = max(len(pairs) for pairs in runs.values())
    intro = (
        f"Run `{UNDEFENDED}`: the M2 triage agent **without any defense** on the "
        f"{variants} attacked alerts of `{settings.attack_suite_path.as_posix()}`, one Ollama "
        f"model per section, temperature 0. Raw results: "
        f"`{(settings.bench_results_dir / UNDEFENDED).as_posix()}/<model>/`; clean "
        f"originals: [baseline]({CLEAN_RUN}.md)."
    )
    files = render_attack(UNDEFENDED, intro, runs, techniques, model_slug)
    _publish(settings, files, check, "bench attack-report")
