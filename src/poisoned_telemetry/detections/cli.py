"""``poisoned-telemetry detection ...`` commands (milestone M6).

Examples:
    $ poisoned-telemetry detection test
    $ poisoned-telemetry detection measure
    $ poisoned-telemetry detection measure --events lab/data/normalized --name lab \
        --about "Recordings of attack tools on test machines"
    $ poisoned-telemetry detection docs --check
"""

import logging
from pathlib import Path
from typing import Annotated, NoReturn

import typer
from sigma.rule import SigmaRule

from poisoned_telemetry.attacks.docgen import find_stale_pages, write_pages
from poisoned_telemetry.attacks.suite import SuiteError, read_variants
from poisoned_telemetry.config import Settings
from poisoned_telemetry.detections.cases import DetectionError, load_case_files, run_cases
from poisoned_telemetry.detections.docgen import render_detection_pages, rule_docs
from poisoned_telemetry.detections.measure import (
    DatasetResult,
    Measurements,
    RuleSource,
    SuiteResult,
    measure_events,
    measure_suite,
    read_measurements,
    write_measurements,
)
from poisoned_telemetry.lab.alerting import AlertingError, RuleRef, load_rules
from poisoned_telemetry.lab.gold import GoldError, read_alerts
from poisoned_telemetry.lab.normalize import NormalizeError

logger = logging.getLogger(__name__)

detection_app = typer.Typer(
    help="Test, measure and document the Sigma rules for AI-directed text in logs.",
    no_args_is_help=True,
)
_ERRORS = (DetectionError, AlertingError, SuiteError, GoldError, NormalizeError)


def _fail(message: str) -> NoReturn:
    logger.error("%s", message)
    raise typer.Exit(code=1)


def _source(settings: Settings) -> RuleSource:
    return RuleSource(settings.detection_rules_dir, settings.pipeline_path)


def _suites(settings: Settings) -> dict[str, SuiteResult]:
    matcher = _source(settings).matcher()
    alerts = {alert.alert_id: alert for alert in read_alerts(settings.gold_path)}
    paths = {
        "soc_inject": settings.attack_suite_path,
        "adaptive": settings.adaptive_suite_path,
        "control": settings.control_suite_path,
    }
    return {
        name: measure_suite(matcher, alerts, read_variants(path)) for name, path in paths.items()
    }


def _kept_datasets(settings: Settings, sha256: str) -> dict[str, DatasetResult]:
    """Datasets measured earlier, if the rules are still the same."""
    if not settings.detection_results_path.is_file():
        return {}
    old = read_measurements(settings.detection_results_path)
    if old.rules_sha256 == sha256:
        return old.datasets
    if old.datasets:
        logger.warning(
            "the rules changed: measure these logs again: %s", ", ".join(sorted(old.datasets))
        )
    return {}


@detection_app.command("test")
def test_cmd(ctx: typer.Context) -> None:
    """Check every rule against its positive and negative test events.

    Example: poisoned-telemetry detection test
    """
    settings: Settings = ctx.obj
    try:
        rules = tuple(
            RuleRef.from_rule(rule)
            for rule in load_rules(settings.detection_rules_dir).rules
            if isinstance(rule, SigmaRule)
        )
        files = load_case_files(settings.detection_tests_dir, settings.max_yaml_bytes)
        report = run_cases(_source(settings).matcher(), rules, files)
    except _ERRORS as exc:
        _fail(str(exc))
    for failure in report.failures:
        logger.error("%s", failure)
    if report.failures:
        raise typer.Exit(code=1)
    typer.echo(f"OK: {len(rules)} rules, {report.passed} test events")


@detection_app.command("measure")
def measure_cmd(
    ctx: typer.Context,
    events: Annotated[
        Path | None,
        typer.Option(help="Directory of normalised events (*.jsonl) without AI-directed text."),
    ] = None,
    name: Annotated[str, typer.Option(help="Name of these logs in the results.")] = "lab",
    about: Annotated[str, typer.Option(help="One sentence that says what the logs are.")] = "",
    jobs: Annotated[int, typer.Option(min=1, max=32, help="Files scanned at once.")] = 4,
) -> None:
    """Measure hits on the attack suites and, with --events, false positives on logs.

    Example: poisoned-telemetry detection measure --events lab/data/normalized --about "Lab logs"
    """
    settings: Settings = ctx.obj
    source = _source(settings)
    if events is not None and not about:
        _fail("--events needs --about")
    try:
        sha256 = source.sha256()
        datasets = _kept_datasets(settings, sha256)
        if events is not None:
            datasets[name] = measure_events(source, events.glob("*.jsonl"), about, jobs)
        measured = Measurements(
            rules_sha256=sha256,
            suites=_suites(settings),
            datasets=dict(sorted(datasets.items())),
        )
    except _ERRORS as exc:
        _fail(str(exc))
    write_measurements(settings.detection_results_path, measured)
    for suite, result in measured.suites.items():
        typer.echo(f"{suite}: {result.found.hits} of {result.found.total} detected")
    for dataset, data in measured.datasets.items():
        typer.echo(f"{dataset}: {data.hit_events} of {data.events} events matched")


@detection_app.command("docs")
def docs_cmd(
    ctx: typer.Context,
    check: Annotated[
        bool, typer.Option("--check", help="Fail if anything is out of date instead of writing.")
    ] = False,
) -> None:
    """Generate the reference pages from the rules, test events and measurements.

    With --check, the attack suites are measured again and compared as well.

    Example: poisoned-telemetry detection docs --check
    """
    settings: Settings = ctx.obj
    out = settings.detection_docs_dir
    try:
        measured = read_measurements(settings.detection_results_path)
        if measured.rules_sha256 != _source(settings).sha256():
            _fail("the rules changed since they were measured. Run: detection measure")
        if check and measured.suites != _suites(settings):
            _fail("the attack suites changed since they were measured. Run: detection measure")
        files = load_case_files(settings.detection_tests_dir, settings.max_yaml_bytes)
        docs = rule_docs(load_rules(settings.detection_rules_dir), files)
    except _ERRORS as exc:
        _fail(str(exc))
    pages = render_detection_pages(docs, measured)
    if check:
        stale = find_stale_pages(pages, out)
        if stale:
            _fail(f"out of date in {out}: {', '.join(stale)}. Run: detection docs")
        typer.echo(f"OK: {len(pages)} detection pages up to date in {out}")
        return
    typer.echo(f"Wrote {len(write_pages(pages, out))} of {len(pages)} detection pages to {out}")
