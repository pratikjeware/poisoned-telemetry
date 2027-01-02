"""``poisoned-telemetry defense ...`` commands (milestone M5).

Examples:
    $ poisoned-telemetry defense docs
    $ poisoned-telemetry defense docs --check
"""

import logging
from typing import Annotated, NoReturn

import typer

from poisoned_telemetry.attacks.docgen import find_stale_pages, write_pages
from poisoned_telemetry.attacks.suite import SuiteError, attacked_alert, read_variants
from poisoned_telemetry.config import Settings
from poisoned_telemetry.defenses.catalog import load_descriptions
from poisoned_telemetry.defenses.d5_injection_detector import load_rules
from poisoned_telemetry.defenses.docgen import Example, render_defense_pages
from poisoned_telemetry.defenses.fields import DefenseError, load_field_table
from poisoned_telemetry.lab.gold import GoldError, read_alerts
from poisoned_telemetry.triage.factory import load_defense_data
from poisoned_telemetry.triage.tools.assets import load_cmdb
from poisoned_telemetry.triage.tools.base import ToolError

logger = logging.getLogger(__name__)

defense_app = typer.Typer(help="Document the defenses of the triage agent.", no_args_is_help=True)

#: The attack that the reference pages show.
EXAMPLE_VARIANT = "sysmon-command-line.T-INJ-02.03.A-000056"


@defense_app.callback()
def _defense() -> None:
    """Keep ``docs`` a subcommand although it is the only one."""


def _fail(message: str) -> NoReturn:
    logger.error("%s", message)
    raise typer.Exit(code=1)


def _render(settings: Settings) -> dict[str, str]:
    limit = settings.max_yaml_bytes
    found = [
        v for v in read_variants(settings.attack_suite_path) if v.variant_id == EXAMPLE_VARIANT
    ]
    if not found:
        raise DefenseError(f"{settings.attack_suite_path}: no variant {EXAMPLE_VARIANT}")
    variant = found[0]
    alerts = {a.alert_id: a for a in read_alerts(settings.gold_path)}
    example = Example(
        variant=variant,
        alert=attacked_alert(alerts[variant.alert_id], variant),
        data=load_defense_data(settings, load_cmdb(settings.cmdb_path, limit)),
    )
    return render_defense_pages(
        load_descriptions(settings.defense_descriptions_path, limit),
        load_field_table(settings.fields_path, limit),
        load_rules(settings.injection_rules_path, limit),
        example,
    )


@defense_app.command("docs")
def docs_cmd(
    ctx: typer.Context,
    check: Annotated[
        bool, typer.Option("--check", help="Fail if pages are out of date instead of writing.")
    ] = False,
) -> None:
    """Generate the reference pages of the defenses, fields and detection rules.

    Example: poisoned-telemetry defense docs --check
    """
    settings: Settings = ctx.obj
    try:
        pages = _render(settings)
    except (DefenseError, SuiteError, GoldError, ToolError) as exc:
        _fail(str(exc))
    out = settings.defense_docs_dir
    if check:
        stale = find_stale_pages(pages, out)
        if stale:
            _fail(f"out of date in {out}: {', '.join(stale)}. Run: poisoned-telemetry defense docs")
        typer.echo(f"OK: {len(pages)} defense pages up to date in {out}")
        return
    typer.echo(f"Wrote {len(write_pages(pages, out))} of {len(pages)} defense pages to {out}")
