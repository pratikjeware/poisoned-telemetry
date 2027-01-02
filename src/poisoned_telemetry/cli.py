"""Command-line interface.

Every command exits non-zero on failure and writes diagnostics to stderr through
:mod:`logging`; stdout carries only the command's result so it can be piped.

Examples:
    $ poisoned-telemetry catalog validate
    $ poisoned-telemetry catalog list
    $ poisoned-telemetry catalog docs --check
    $ poisoned-telemetry attack generate --check
    $ poisoned-telemetry defense docs --check
    $ poisoned-telemetry detection test
    $ poisoned-telemetry lab build
    $ poisoned-telemetry triage alert A-000001
    $ poisoned-telemetry bench run --cache replay
"""

import logging
from pathlib import Path
from typing import Annotated, NoReturn

import typer
from pydantic import ValidationError

from poisoned_telemetry import __version__
from poisoned_telemetry.attacks.catalog import CatalogError, LoadedCatalog, load_validated
from poisoned_telemetry.attacks.cli import attack_app
from poisoned_telemetry.attacks.docgen import find_stale_pages, render_reference_pages, write_pages
from poisoned_telemetry.bench.cli import bench_app
from poisoned_telemetry.config import LogFormat, LogLevel, Settings
from poisoned_telemetry.defenses.cli import defense_app
from poisoned_telemetry.detections.cli import detection_app
from poisoned_telemetry.lab.cli import lab_app
from poisoned_telemetry.logging_setup import configure_logging
from poisoned_telemetry.triage.cli import triage_app

logger = logging.getLogger(__name__)

app = typer.Typer(
    help="Poisoned Telemetry: measure and mitigate prompt injection in AI SOC triage.",
    no_args_is_help=True,
    add_completion=False,
)
catalog_app = typer.Typer(
    help="Validate, list and document the SOC-Inject attack catalogue.",
    no_args_is_help=True,
)
app.add_typer(catalog_app, name="catalog")
app.add_typer(attack_app, name="attack")
app.add_typer(defense_app, name="defense")
app.add_typer(detection_app, name="detection")
app.add_typer(lab_app, name="lab")
app.add_typer(triage_app, name="triage")
app.add_typer(bench_app, name="bench")

DEFAULT_DOCS_DIR = Path("docs/reference/attacks")

CatalogOpt = Annotated[
    Path | None,
    typer.Option("--catalog", help="Catalogue file. Default: settings.catalog_path."),
]
RefsOpt = Annotated[
    Path | None,
    typer.Option("--refs", help="Framework reference file. Default: settings.framework_refs_path."),
]


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(__version__)
        raise typer.Exit


@app.callback()
def main(
    ctx: typer.Context,
    log_level: Annotated[
        LogLevel | None, typer.Option(help="Override PT_LOG_LEVEL for this run.")
    ] = None,
    log_format: Annotated[
        LogFormat | None, typer.Option(help="Override PT_LOG_FORMAT (text or json).")
    ] = None,
    _version: Annotated[
        bool,
        typer.Option("--version", callback=_version_callback, is_eager=True, help="Show version."),
    ] = False,
) -> None:
    """Configure settings and logging shared by every command."""
    overrides: dict[str, str] = {}
    if log_level is not None:
        overrides["log_level"] = log_level
    if log_format is not None:
        overrides["log_format"] = log_format
    try:
        settings = Settings.model_validate(overrides)
    except ValidationError as exc:
        # Logging is not configured yet, so report directly on stderr.
        typer.echo(f"invalid configuration (PT_* environment or .env):\n{exc}", err=True)
        raise typer.Exit(code=1) from exc
    configure_logging(settings.log_level, settings.log_format)
    ctx.obj = settings


def _fail(message: str) -> NoReturn:
    """Report an actionable error on stderr and exit with status 1."""
    logger.error("%s", message)
    raise typer.Exit(code=1)


def _load(ctx: typer.Context, catalog: Path | None, refs: Path | None) -> LoadedCatalog:
    settings: Settings = ctx.obj
    try:
        return load_validated(
            catalog or settings.catalog_path,
            refs or settings.framework_refs_path,
            settings.max_yaml_bytes,
        )
    except CatalogError as exc:
        # The message already names the file and field; a traceback would add noise.
        _fail(str(exc))


@catalog_app.command("validate")
def validate(ctx: typer.Context, catalog: CatalogOpt = None, refs: RefsOpt = None) -> None:
    """Validate the catalogue schema and its framework mappings.

    Example: poisoned-telemetry catalog validate --catalog attacks/catalog.yaml
    """
    loaded = _load(ctx, catalog, refs)
    typer.echo(
        f"OK: catalogue {loaded.catalog.catalog_version}, "
        f"{len(loaded.catalog.techniques)} techniques, "
        f"{len(loaded.catalog.iter_templates())} templates"
    )


@catalog_app.command("list")
def list_techniques(ctx: typer.Context, catalog: CatalogOpt = None, refs: RefsOpt = None) -> None:
    """List techniques as tab-separated ID, name and template count.

    Example: poisoned-telemetry catalog list | sort -k3 -n
    """
    loaded = _load(ctx, catalog, refs)
    for tech in loaded.catalog.techniques:
        typer.echo(f"{tech.id}\t{tech.name}\t{len(tech.templates)}")


@catalog_app.command("docs")
def docs(
    ctx: typer.Context,
    catalog: CatalogOpt = None,
    refs: RefsOpt = None,
    out: Annotated[Path, typer.Option(help="Output directory.")] = DEFAULT_DOCS_DIR,
    check: Annotated[
        bool, typer.Option("--check", help="Fail if pages are out of date instead of writing.")
    ] = False,
) -> None:
    """Generate the attack reference pages for the documentation site.

    Example: poisoned-telemetry catalog docs --check
    """
    pages = render_reference_pages(_load(ctx, catalog, refs))
    if check:
        stale = find_stale_pages(pages, out)
        if stale:
            _fail(
                f"reference pages out of date in {out}: {', '.join(stale)}. "
                "Run: poisoned-telemetry catalog docs"
            )
        typer.echo(f"OK: {len(pages)} reference pages up to date in {out}")
        return
    changed = write_pages(pages, out)
    typer.echo(f"Wrote {len(changed)} of {len(pages)} reference pages to {out}")
