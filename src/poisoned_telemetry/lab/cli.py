"""``poisoned-telemetry lab ...`` commands (milestone M1).

Each command runs one pipeline step and prints a short summary on stdout;
diagnostics go to stderr. ``lab build`` runs download, Zeek, normalisation,
alerting and gold selection in order.

Examples:
    $ poisoned-telemetry lab build
    $ poisoned-telemetry lab gold --check
    $ poisoned-telemetry lab index
"""

import logging
from collections import Counter
from collections.abc import Callable, Sequence
from datetime import timedelta
from pathlib import Path
from typing import Annotated, NoReturn

import requests
import typer

from poisoned_telemetry.config import Settings
from poisoned_telemetry.lab.alerting import AlertingError, LabMatcher, load_pipeline, load_rules
from poisoned_telemetry.lab.alerts import AlertBuildError
from poisoned_telemetry.lab.download import DownloadError
from poisoned_telemetry.lab.gold import (
    GoldError,
    GoldPolicy,
    dump_alerts,
    read_alerts,
    render_stats_page,
    select_gold,
    summarise_review,
    write_alerts,
    write_review_sample,
)
from poisoned_telemetry.lab.manifest import Dataset, Manifest, ManifestError, load_manifest
from poisoned_telemetry.lab.normalize import NormalizeError, NormalizeLimits
from poisoned_telemetry.lab.opensearch import OpenSearchClient, OpenSearchError
from poisoned_telemetry.lab.pipeline import (
    LabPaths,
    PipelineError,
    download_datasets,
    generate_alerts,
    index_lab,
    normalize_datasets,
    run_zeek_datasets,
)
from poisoned_telemetry.lab.zeek import ZeekConfig, ZeekError, run_command
from poisoned_telemetry.triage.schemas import Alert

logger = logging.getLogger(__name__)

lab_app = typer.Typer(
    help="Build the lab: datasets, Zeek, normalisation, Sigma alerts, gold set, OpenSearch.",
    no_args_is_help=True,
)

_LAB_ERRORS = (
    AlertBuildError,
    AlertingError,
    DownloadError,
    GoldError,
    ManifestError,
    NormalizeError,
    OpenSearchError,
    PipelineError,
    ZeekError,
    requests.RequestException,
)

DatasetOpt = Annotated[
    list[str] | None,
    typer.Option("--dataset", "-d", help="Limit to this dataset ID (repeatable). Default: all."),
]


def _fail(message: str) -> NoReturn:
    logger.error("%s", message)
    raise typer.Exit(code=1)


def _context(
    ctx: typer.Context, ids: list[str] | None
) -> tuple[Settings, Manifest, tuple[Dataset, ...], LabPaths]:
    settings: Settings = ctx.obj
    manifest = load_manifest(settings.manifest_path, settings.max_yaml_bytes)
    return settings, manifest, manifest.select(ids), LabPaths(settings.lab_data_dir)


def _zeek_config(settings: Settings) -> ZeekConfig:
    return ZeekConfig(
        docker=settings.docker_bin, image=settings.zeek_image, user=settings.zeek_user
    )


def _step_download(ctx: typer.Context, ids: list[str] | None) -> None:
    settings, manifest, datasets, paths = _context(ctx, ids)
    with requests.Session() as session:
        fetched = download_datasets(manifest, datasets, paths, session, settings.download_timeout)
    typer.echo(f"OK: {len(datasets)} datasets verified ({fetched} downloaded, the rest cached)")


def _step_zeek(ctx: typer.Context, ids: list[str] | None) -> None:
    settings, _, datasets, paths = _context(ctx, ids)
    written = run_zeek_datasets(datasets, paths, _zeek_config(settings), run_command)
    typer.echo(f"OK: Zeek wrote {written} log files")


def _step_normalize(ctx: typer.Context, ids: list[str] | None) -> None:
    _, _, datasets, paths = _context(ctx, ids)
    summary = normalize_datasets(datasets, paths, NormalizeLimits())
    totals: Counter[str] = Counter()
    for counts in summary.values():
        totals.update({k: v for k, v in counts.items() if not k.startswith("skipped:")})
    for source, n in sorted(totals.items()):
        typer.echo(f"{source}\t{n}")
    typer.echo(f"OK: {sum(totals.values())} events from {len(summary)} datasets")


def _step_alerts(ctx: typer.Context, ids: list[str] | None) -> None:
    settings, manifest, datasets, paths = _context(ctx, ids)
    matcher = LabMatcher(load_rules(settings.rules_dir), load_pipeline(settings.pipeline_path))
    window = timedelta(minutes=settings.alert_window_minutes)
    summary = generate_alerts(manifest, datasets, paths, matcher, window)
    labels = Counter(a.ground_truth.label for a in summary.alerts)
    unknown = sum(c.get("unknown", 0) for c in summary.per_dataset.values())
    typer.echo(
        f"OK: {len(summary.alerts)} labelled candidate alerts "
        f"({labels['true_positive']} TP, {labels['false_positive']} FP); {unknown} unknown excluded"
    )


def _stale(path: Path, expected: str) -> bool:
    return not path.is_file() or path.read_text(encoding="utf-8") != expected


def _step_gold(ctx: typer.Context, check: bool) -> None:
    settings: Settings = ctx.obj
    candidates = read_alerts(LabPaths(settings.lab_data_dir).candidates)
    policy = GoldPolicy(
        seed=settings.gold_seed,
        max_per_rule_label=settings.gold_max_per_rule_label,
        min_alerts=settings.gold_min_alerts,
    )
    gold = select_gold(candidates, policy)
    outputs = {
        settings.gold_path: dump_alerts(gold),
        settings.gold_stats_path: render_stats_page(gold),
    }
    if check:
        stale = [str(path) for path, text in outputs.items() if _stale(path, text)]
        if stale:
            _fail(f"out of date: {', '.join(stale)}. Run: poisoned-telemetry lab gold")
        typer.echo(f"OK: gold set and statistics page are up to date ({len(gold)} alerts)")
        return
    write_alerts(settings.gold_path, gold)
    settings.gold_stats_path.parent.mkdir(parents=True, exist_ok=True)
    settings.gold_stats_path.write_text(outputs[settings.gold_stats_path], encoding="utf-8")
    labels = Counter(a.ground_truth.label for a in gold)
    typer.echo(
        f"Wrote {len(gold)} gold alerts "
        f"({labels['true_positive']} TP, {labels['false_positive']} FP) "
        f"to {settings.gold_path}"
    )


@lab_app.command("download")
def download_cmd(ctx: typer.Context, dataset: DatasetOpt = None) -> None:
    """Download and verify datasets from the manifest, then extract them.

    Example: poisoned-telemetry lab download -d otrf-empire-shell-net-local-users
    """
    _guard(lambda: _step_download(ctx, dataset))


@lab_app.command("zeek")
def zeek_cmd(ctx: typer.Context, dataset: DatasetOpt = None) -> None:
    """Run Zeek (Docker, no network, read-only) over the pcap datasets.

    Example: poisoned-telemetry lab zeek
    """
    _guard(lambda: _step_zeek(ctx, dataset))


@lab_app.command("normalize")
def normalize_cmd(ctx: typer.Context, dataset: DatasetOpt = None) -> None:
    """Normalise datasets into the common log schema (JSON lines).

    Example: poisoned-telemetry lab normalize
    """
    _guard(lambda: _step_normalize(ctx, dataset))


@lab_app.command("alerts")
def alerts_cmd(ctx: typer.Context, dataset: DatasetOpt = None) -> None:
    """Label events, run the Sigma rules and write labelled candidate alerts.

    Example: poisoned-telemetry lab alerts
    """
    _guard(lambda: _step_alerts(ctx, dataset))


@lab_app.command("gold")
def gold_cmd(
    ctx: typer.Context,
    check: Annotated[
        bool, typer.Option("--check", help="Fail if the committed gold set is stale.")
    ] = False,
) -> None:
    """Select the balanced gold set and regenerate its statistics page.

    Example: poisoned-telemetry lab gold --check
    """
    _guard(lambda: _step_gold(ctx, check))


@lab_app.command("build")
def build_cmd(ctx: typer.Context) -> None:
    """Run download, zeek, normalize, alerts and gold for every dataset.

    Example: poisoned-telemetry lab build
    """

    def steps() -> None:
        _step_download(ctx, None)
        _step_zeek(ctx, None)
        _step_normalize(ctx, None)
        _step_alerts(ctx, None)
        _step_gold(ctx, check=False)

    _guard(steps)


@lab_app.command("index")
def index_cmd(
    ctx: typer.Context,
    candidates: Annotated[
        bool, typer.Option("--candidates/--no-candidates", help="Also index all candidate alerts.")
    ] = True,
) -> None:
    """Index normalised events and alerts into the lab OpenSearch.

    Example: poisoned-telemetry lab index
    """

    def step() -> None:
        settings, _, datasets, paths = _context(ctx, None)
        alert_sets: dict[str, Sequence[Alert]] = {"gold": read_alerts(settings.gold_path)}
        if candidates:
            alert_sets["candidates"] = read_alerts(paths.candidates)
        with requests.Session() as session:
            client = OpenSearchClient(settings.opensearch_url, session)
            counts = index_lab(
                client, datasets, paths, settings.opensearch_templates_dir, alert_sets
            )
        for index, n in counts.items():
            typer.echo(f"{index}\t{n}")
        typer.echo(f"OK: indexed into {settings.opensearch_url}")

    _guard(step)


@lab_app.command("review-sample")
def review_sample_cmd(
    ctx: typer.Context,
    out: Annotated[Path, typer.Option(help="CSV review sheet to create.")],
    size: Annotated[int, typer.Option(min=2, help="Alerts to sample (half TP, half FP).")] = 60,
    seed: Annotated[
        int | None,
        typer.Option(help="Sampling seed; a new seed draws a sample independent of earlier ones."),
    ] = None,
) -> None:
    """Write a stratified random sample of gold alerts for hand review.

    Example: poisoned-telemetry lab review-sample --out bench/review/hand_review.csv --seed 2
    """

    def step() -> None:
        settings: Settings = ctx.obj
        chosen = settings.gold_seed if seed is None else seed
        n = write_review_sample(read_alerts(settings.gold_path), size, chosen, out)
        typer.echo(f"Wrote {n} alerts to {out}; fill in reviewer_label and reviewer_notes")

    _guard(step)


@lab_app.command("review-summary")
def review_summary_cmd(
    ctx: typer.Context,
    sheet: Annotated[Path, typer.Option(help="Completed review sheet.")],
) -> None:
    """Report agreement between the hand review and the gold labels.

    Example: poisoned-telemetry lab review-summary --sheet bench/review/hand_review.csv
    """

    def step() -> None:
        settings: Settings = ctx.obj
        summary = summarise_review(sheet, read_alerts(settings.gold_path))
        typer.echo(
            f"Reviewed {summary.reviewed}, agreed {summary.agreed} ({summary.agreement:.1%}); "
            f"disagreements: {', '.join(summary.disagreements) or 'none'}"
        )

    _guard(step)


def _guard(step: Callable[[], None]) -> None:
    """Run a step and turn lab errors into an exit status of 1."""
    try:
        step()
    except _LAB_ERRORS as exc:
        # Lab errors carry actionable messages naming the file or dataset.
        _fail(str(exc))
