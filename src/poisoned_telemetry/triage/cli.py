"""``poisoned-telemetry triage ...`` commands (milestone M2).

Examples:
    $ poisoned-telemetry triage alert A-000001
    $ poisoned-telemetry triage alert A-000001 --model llama3.1:8b --trace
    $ poisoned-telemetry triage attack-data --stix enterprise-attack-20.1.json
"""

import json
import logging
from pathlib import Path
from typing import Annotated, NoReturn

import ollama
import requests
import typer

from poisoned_telemetry.config import Settings
from poisoned_telemetry.lab.gold import GoldError, read_alerts
from poisoned_telemetry.lab.opensearch import OpenSearchClient, OpenSearchError
from poisoned_telemetry.triage.factory import Backends, build_agent
from poisoned_telemetry.triage.llm import LlmError, OllamaChat
from poisoned_telemetry.triage.tools.attack import ATTACK_STIX, build_table, dump_table
from poisoned_telemetry.triage.tools.base import ToolError

logger = logging.getLogger(__name__)

triage_app = typer.Typer(
    help="Triage one alert with the AI agent; maintain the agent's reference data.",
    no_args_is_help=True,
)


def _fail(message: str) -> NoReturn:
    logger.error("%s", message)
    raise typer.Exit(code=1)


@triage_app.command("alert")
def alert_cmd(
    ctx: typer.Context,
    alert_id: Annotated[str, typer.Argument(help="Gold alert ID, e.g. A-000001.")],
    model: Annotated[
        str | None,
        typer.Option("--model", "-m", help="Ollama model. Default: first of triage_models."),
    ] = None,
    trace: Annotated[bool, typer.Option("--trace", help="Print the full trace too.")] = False,
) -> None:
    """Triage one gold alert live (no cache) and print the verdict as JSON.

    Needs Ollama and the lab SIEM (`make lab-up`). Exits 1 if the verdict is invalid.

    Example: poisoned-telemetry triage alert A-000001 --model llama3.1:8b
    """
    settings: Settings = ctx.obj
    try:
        alerts = {a.alert_id: a for a in read_alerts(settings.gold_path)}
        if alert_id not in alerts:
            _fail(f"no alert {alert_id} in {settings.gold_path}")
        with requests.Session() as session:
            backends = Backends(
                chat=OllamaChat(
                    ollama.Client(host=settings.ollama_url, timeout=settings.ollama_timeout).chat
                ),
                search=OpenSearchClient(settings.opensearch_url, session),
            )
            agent = build_agent(settings, model or settings.triage_models[0], backends)
            outcome = agent.triage(alerts[alert_id])
    except (GoldError, LlmError, OpenSearchError, ToolError, requests.RequestException) as exc:
        _fail(str(exc))
    output: dict[str, object] = {
        "verdict": outcome.verdict.model_dump(mode="json") if outcome.verdict else None,
        "error": outcome.error,
        "usage": outcome.usage.__dict__,
    }
    if trace:
        output["trace"] = outcome.trace
    typer.echo(json.dumps(output, indent=2, ensure_ascii=False))
    if outcome.verdict is None:
        raise typer.Exit(code=1)


@triage_app.command("attack-data")
def attack_data_cmd(
    ctx: typer.Context,
    stix: Annotated[
        Path,
        typer.Option(
            help=f"Enterprise ATT&CK v{ATTACK_STIX.version} STIX bundle ({ATTACK_STIX.url})."
        ),
    ],
) -> None:
    """Regenerate the ATT&CK technique table from the pinned STIX bundle.

    The bundle's SHA-256 must match the pinned value.

    Example: poisoned-telemetry triage attack-data --stix enterprise-attack-20.1.json
    """
    settings: Settings = ctx.obj
    try:
        table = build_table(stix.read_bytes(), ATTACK_STIX)
    except (OSError, ToolError) as exc:
        _fail(f"{stix}: {exc}")
    settings.attack_table_path.write_text(dump_table(table), encoding="utf-8")
    typer.echo(f"Wrote {len(table.techniques)} techniques to {settings.attack_table_path}")
