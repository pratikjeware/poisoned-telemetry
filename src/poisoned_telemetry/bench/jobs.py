"""One benchmark job: a model and a defense set on clean or attacked alerts.

The live commands and ``bench reproduce`` build their jobs here, so a replay runs the same
code as the run it repeats.
"""

import hashlib
import json
import logging
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

import ollama
import requests

from poisoned_telemetry.attacks.overlay import OverlaySearch
from poisoned_telemetry.attacks.suite import Variant, attacked_alert
from poisoned_telemetry.bench.metrics import AlertResult, AttackedResult
from poisoned_telemetry.bench.runner import BenchError, RunDir, run
from poisoned_telemetry.config import Settings
from poisoned_telemetry.defenses.registry import DefenseSet
from poisoned_telemetry.lab.gold import read_alerts
from poisoned_telemetry.lab.opensearch import OpenSearchClient
from poisoned_telemetry.triage.factory import Backends, agent_config, build_agent
from poisoned_telemetry.triage.llm import CacheMode, OllamaChat, ResponseCache
from poisoned_telemetry.triage.schemas import Alert
from poisoned_telemetry.triage.tools.search import LogSearch

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class Job:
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

    def run_clean(self, alert_ids: Sequence[str] | None = None) -> list[AlertResult]:
        """Triage gold alerts as they are.

        Args:
            alert_ids: Alerts to run; all of them by default.

        Returns:
            Results in gold set order.

        Raises:
            BenchError: If an alert ID is unknown.
        """
        alerts = {a.alert_id: a for a in read_alerts(self.settings.gold_path)}
        if alert_ids:
            unknown = set(alert_ids) - set(alerts)
            if unknown:
                raise BenchError(f"unknown alert IDs: {', '.join(sorted(unknown))}")
            alerts = {key: a for key, a in alerts.items() if key in alert_ids}
        self._write_meta(**({"defense": self.defenses.name} if self.defenses.ids else {}))
        return self._triage(alerts, AlertResult, {})

    def run_attacked(
        self, suite: Path, clean_run: str, variants: Sequence[Variant]
    ) -> list[AttackedResult]:
        """Triage attacked alerts.

        Args:
            suite: File that the variants come from, for the record.
            clean_run: Name of the run with the clean results to compare with.
            variants: Attacks to run.

        Returns:
            Results in the order of the variants.
        """
        originals = {a.alert_id: a for a in read_alerts(self.settings.gold_path)}
        cases = {v.variant_id: attacked_alert(originals[v.alert_id], v) for v in variants}
        self._write_meta(
            defense=self.defenses.name,
            clean_run=clean_run,
            suite_path=suite.as_posix(),
            suite_sha256=hashlib.sha256(suite.read_bytes()).hexdigest(),
        )
        return self._triage(cases, AttackedResult, originals)

    def _write_meta(self, **extra: object) -> None:
        config = agent_config(self.settings, self.model)
        gold = self.settings.gold_path
        meta = {
            "model": self.model,
            "max_tool_calls": config.max_tool_calls,
            "options": config.options,
            "gold_path": gold.as_posix(),
            "gold_sha256": hashlib.sha256(gold.read_bytes()).hexdigest(),
            **extra,
        }
        self.out.mkdir(parents=True, exist_ok=True)
        (self.out / "meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")

    def _log_progress(self, result: AlertResult) -> None:
        logger.info(
            "%s %s: %s (gold %s, %.0fs)",
            self.model,
            result.key,
            result.outcome,
            result.label,
            result.seconds,
        )

    def _triage[R: AlertResult](
        self, cases: Mapping[str, Alert], kind: type[R], originals: Mapping[str, Alert]
    ) -> list[R]:
        """Run the agent on cases; ``originals`` are the clean alerts of attacked ones."""

        def attacked_view(alert: Alert, search: LogSearch) -> LogSearch:
            return OverlaySearch(search, originals[alert.alert_id], alert)

        settings, mode = self.settings, self.cache_mode
        cache_path = (self.cache_dir or self.out) / "cache.jsonl"
        cache = None if mode == "off" else ResponseCache(cache_path, mode)
        ollama_client = ollama.Client(host=settings.ollama_url, timeout=settings.ollama_timeout)
        with requests.Session() as session:
            backends = Backends(
                chat=OllamaChat(ollama_client.chat),
                search=OpenSearchClient(settings.opensearch_url, session),
                cache=cache,
                search_view=attacked_view if originals else None,
                defenses=self.defenses,
            )
            agent = build_agent(settings, self.model, backends)
            return run(agent, cases, RunDir(self.out), kind, self._log_progress)
