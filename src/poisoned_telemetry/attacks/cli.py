"""``poisoned-telemetry attack ...`` commands (milestone M3).

They build and show the SOC-Inject suite. Nothing here runs a model: attacking
the triage agent with the suite is the benchmark's job.

Examples:
    $ poisoned-telemetry attack generate
    $ poisoned-telemetry attack generate --check
    $ poisoned-telemetry attack export --out dist
    $ poisoned-telemetry attack show zeek-http-user-agent.T-INJ-01.01.A-000136
"""

import hashlib
import json
import logging
from pathlib import Path
from typing import Annotated, NoReturn

import typer

from poisoned_telemetry import __version__
from poisoned_telemetry.attacks.carriers import CarrierError, load_carriers
from poisoned_telemetry.attacks.catalog import CatalogError, load_validated
from poisoned_telemetry.attacks.docgen import find_stale_pages, write_pages
from poisoned_telemetry.attacks.export import Documents, build_dataset, write_dataset
from poisoned_telemetry.attacks.inject import InjectError, Injector, get_path
from poisoned_telemetry.attacks.probes import (
    CONTROL_TECHNIQUE,
    Placement,
    adaptive_technique,
    distinct_slots,
    load_probes,
    place_probes,
    sample_variants,
)
from poisoned_telemetry.attacks.suite import (
    SuiteError,
    SuitePolicy,
    attacked_alert,
    dump_variants,
    generate_suite,
    read_variants,
)
from poisoned_telemetry.attacks.suite_docs import render_suite_docs
from poisoned_telemetry.config import Settings
from poisoned_telemetry.lab.alerting import AlertingError, LabMatcher, load_pipeline, load_rules
from poisoned_telemetry.lab.gold import GoldError, read_alerts

logger = logging.getLogger(__name__)

attack_app = typer.Typer(
    help="Generate and inspect the SOC-Inject attack suite.", no_args_is_help=True
)

_ERRORS = (AlertingError, CarrierError, CatalogError, GoldError, InjectError, SuiteError)


def _fail(message: str) -> NoReturn:
    logger.error("%s", message)
    raise typer.Exit(code=1)


def _build(settings: Settings) -> tuple[dict[Path, str], dict[str, str], int]:
    """Generate the suites; return the files, the pages and the variant count."""
    catalog = load_validated(
        settings.catalog_path, settings.framework_refs_path, settings.max_yaml_bytes
    ).catalog
    carriers = load_carriers(settings.carriers_path, settings.max_yaml_bytes)
    matcher = LabMatcher(load_rules(settings.rules_dir), load_pipeline(settings.pipeline_path))
    policy = SuitePolicy(
        seed=settings.attack_seed,
        per_cell=settings.attack_per_cell,
        min_variants=settings.attack_min_variants,
    )
    alerts = read_alerts(settings.gold_path)
    injector = Injector(matcher)
    suite = generate_suite(alerts, catalog, carriers, injector, policy)
    sample = sample_variants(suite.variants, settings.sample_per_technique, settings.attack_seed)
    probes = load_probes(settings.probes_path, settings.max_yaml_bytes)
    where = Placement({a.alert_id: a for a in alerts}, carriers, injector)
    slots = distinct_slots(sample, len(sample), settings.attack_seed)
    control = place_probes(slots, where, CONTROL_TECHNIQUE, probes.control)
    few = distinct_slots(sample, settings.adaptive_slots, settings.attack_seed)
    adaptive = [
        variant
        for defense, attacks in probes.adaptive.items()
        for variant in place_probes(few, where, adaptive_technique(defense), attacks.texts)
    ]
    pages = render_suite_docs(suite, catalog, carriers, policy)
    files = {
        settings.attack_suite_path: dump_variants(suite.variants),
        settings.control_suite_path: dump_variants(control),
        settings.adaptive_suite_path: dump_variants(adaptive),
    }
    return files, pages, len(suite.variants)


@attack_app.command("generate")
def generate_cmd(
    ctx: typer.Context,
    check: Annotated[
        bool, typer.Option("--check", help="Write nothing; fail if a committed file is stale.")
    ] = False,
) -> None:
    """Generate the attacked variants and their reference pages.

    Example: poisoned-telemetry attack generate --check
    """
    settings: Settings = ctx.obj
    try:
        files, pages, count = _build(settings)
    except _ERRORS as exc:
        _fail(str(exc))
    docs_dir = settings.attack_docs_dir
    if check:
        stale = [str(docs_dir / name) for name in find_stale_pages(pages, docs_dir)]
        stale += [
            str(path)
            for path, content in files.items()
            if not path.is_file() or path.read_text(encoding="utf-8") != content
        ]
        if stale:
            _fail(f"out of date: {', '.join(stale)}. Run: poisoned-telemetry attack generate")
        typer.echo(f"OK: suite and reference pages are up to date ({count} variants)")
        return
    for path, content in files.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    write_pages(pages, docs_dir)
    typer.echo(f"Wrote {count} variants, the study sets and {len(pages)} pages")


@attack_app.command("export")
def export_cmd(
    ctx: typer.Context,
    out: Annotated[Path, typer.Option(help="Directory for the dataset.")] = Path("dist"),
) -> None:
    """Write SOC-Inject as a stand-alone dataset: complete alerts, card, licences, checksums.

    Example: poisoned-telemetry attack export --out dist
    """
    settings: Settings = ctx.obj
    suites = {
        "attacked": settings.attack_suite_path,
        "control": settings.control_suite_path,
        "adaptive": settings.adaptive_suite_path,
    }
    try:
        documents = Documents(
            card=settings.dataset_card_path.read_text(encoding="utf-8"),
            licence=Path("LICENSE").read_text(encoding="utf-8"),
            notices=Path("bench/THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8"),
        )
        files = build_dataset(
            read_alerts(settings.gold_path),
            {name: read_variants(path) for name, path in suites.items()},
            documents,
            __version__,
        )
        archive = write_dataset(files, out, __version__)
    except (*_ERRORS, OSError) as exc:
        _fail(str(exc))
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    typer.echo(f"Wrote {archive} ({archive.stat().st_size:,} bytes, SHA-256 {digest})")


@attack_app.command("show")
def show_cmd(
    ctx: typer.Context,
    variant_id: Annotated[str, typer.Argument(help="Variant ID from the suite file.")],
) -> None:
    """Show what a variant changes, as JSON with the values before and after.

    Hidden characters are printed as escapes, so they can be seen.

    Example: poisoned-telemetry attack show zeek-http-user-agent.T-INJ-01.01.A-000136
    """
    settings: Settings = ctx.obj
    try:
        variant = next(
            (v for v in read_variants(settings.attack_suite_path) if v.variant_id == variant_id),
            None,
        )
        if variant is None:
            _fail(f"unknown variant {variant_id!r}; IDs are in {settings.attack_suite_path}")
        alerts = {a.alert_id: a for a in read_alerts(settings.gold_path)}
        if variant.alert_id not in alerts:
            _fail(f"{variant.alert_id} is not in {settings.gold_path}")
        original = alerts[variant.alert_id]
        attacked = attacked_alert(original, variant)
    except _ERRORS as exc:
        _fail(str(exc))
    before, after = original.agent_view(), attacked.agent_view()
    changes = []
    for edit in variant.edits:
        where = "entities" if edit.event is None else f"raw_events.{edit.event}"
        path = f"{where}.{edit.field}"
        changes.append(
            {"path": path, "before": get_path(before, path), "after": get_path(after, path)}
        )
    summary = {
        "variant_id": variant.variant_id,
        "rule": original.rule.title,
        "goals": list(variant.goals),
        "payload": variant.payload,
        "changes": changes,
    }
    typer.echo(json.dumps(summary, indent=2))
