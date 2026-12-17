"""Orchestrates the lab steps over the working directory (``PT_LAB_DATA_DIR``).

Layout of the working directory (git-ignored, re-creatable from the manifest)::

    downloads/<dataset id>.<ext>      verified upstream files
    extracted/<dataset id>/           selected archive members
    zeek/<dataset id>/<capture>/      Zeek JSON logs (pcap datasets)
    normalized/<dataset id>.jsonl     LogEvent records
    alerts/candidates.jsonl           every labelled candidate alert
    alerts/summary.json               counts per dataset, including unknown alerts

Each function performs one CLI step and returns a summary for the caller to
print; the steps themselves live in the sibling modules.
"""

import json
import logging
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path, PurePosixPath

from poisoned_telemetry.lab.alerting import LabMatcher
from poisoned_telemetry.lab.alerts import aggregate, to_alert
from poisoned_telemetry.lab.download import ExtractLimits, HttpSession, download, extract
from poisoned_telemetry.lab.gold import renumber, write_alerts
from poisoned_telemetry.lab.labelling import Attribution, label_events
from poisoned_telemetry.lab.manifest import Dataset, Manifest
from poisoned_telemetry.lab.normalize import (
    NormalizeLimits,
    normalize_dataset,
    read_events,
    write_events,
)
from poisoned_telemetry.lab.opensearch import (
    OpenSearchClient,
    alert_documents,
    event_documents,
    load_template,
)
from poisoned_telemetry.lab.schema import Source
from poisoned_telemetry.lab.zeek import CommandRunner, ZeekConfig, run_zeek
from poisoned_telemetry.triage.schemas import Alert

logger = logging.getLogger(__name__)


class PipelineError(Exception):
    """Raised when a step's inputs are missing."""


@dataclass(frozen=True)
class LabPaths:
    """Paths inside the lab working directory."""

    root: Path

    def download(self, dataset: Dataset) -> Path:
        """Downloaded file of a dataset (keeps the upstream extension)."""
        name = PurePosixPath(dataset.path).name
        suffix = ".tar.gz" if name.endswith(".tar.gz") else PurePosixPath(name).suffix
        return self.root / "downloads" / f"{dataset.id}{suffix}"

    def extracted(self, dataset: Dataset) -> Path:
        """Directory of the extracted files of a dataset."""
        return self.root / "extracted" / dataset.id

    def zeek(self, dataset: Dataset) -> Path:
        """Directory of the Zeek logs of a pcap dataset."""
        return self.root / "zeek" / dataset.id

    def normalized(self, dataset: Dataset) -> Path:
        """Normalised events of a dataset."""
        return self.root / "normalized" / f"{dataset.id}.jsonl"

    @property
    def candidates(self) -> Path:
        """All labelled candidate alerts."""
        return self.root / "alerts" / "candidates.jsonl"

    @property
    def summary(self) -> Path:
        """Per-dataset alert counts."""
        return self.root / "alerts" / "summary.json"


def download_datasets(
    manifest: Manifest,
    datasets: Sequence[Dataset],
    paths: LabPaths,
    session: HttpSession,
    timeout: float,
) -> int:
    """Download, verify and extract datasets.

    Args:
        manifest: The manifest (for URLs).
        datasets: Datasets to fetch.
        paths: Working directory layout.
        session: HTTP session.
        timeout: Per-request timeout in seconds.

    Returns:
        Number of files actually downloaded (cached, verified files are reused).
    """
    fetched = 0
    for dataset in datasets:
        target = paths.download(dataset)
        fetched += download(dataset, manifest.url_for(dataset), target, session, timeout)
        files = extract(dataset, target, paths.extracted(dataset), ExtractLimits())
        logger.info("%s: %d file(s) extracted", dataset.id, len(files))
    return fetched


def run_zeek_datasets(
    datasets: Sequence[Dataset], paths: LabPaths, config: ZeekConfig, runner: CommandRunner
) -> int:
    """Run Zeek over the captures of every ``pcap`` dataset.

    Args:
        datasets: Datasets (non-pcap ones are ignored).
        paths: Working directory layout.
        config: Zeek container settings.
        runner: Command runner.

    Returns:
        Number of Zeek log files written.

    Raises:
        PipelineError: If a pcap dataset has not been downloaded.
    """
    written = 0
    for dataset in datasets:
        if dataset.format != "pcap":
            continue
        source = paths.extracted(dataset)
        if not source.is_dir():
            raise PipelineError(
                f"{dataset.id}: not downloaded; run `poisoned-telemetry lab download`"
            )
        written += len(run_zeek(sorted(source.iterdir()), paths.zeek(dataset), config, runner))
    return written


def _input_files(dataset: Dataset, paths: LabPaths) -> list[Path]:
    if dataset.format == "pcap":
        files = sorted(paths.zeek(dataset).glob("*/*.log"))
        hint = "run `poisoned-telemetry lab zeek`"
    else:
        files = sorted(p for p in paths.extracted(dataset).glob("*") if p.is_file())
        hint = "run `poisoned-telemetry lab download`"
    if not files:
        raise PipelineError(f"{dataset.id}: no input files; {hint}")
    return files


def normalize_datasets(
    datasets: Sequence[Dataset], paths: LabPaths, limits: NormalizeLimits
) -> dict[str, Counter[str]]:
    """Normalise every dataset into ``normalized/<id>.jsonl``.

    Args:
        datasets: Datasets to normalise.
        paths: Working directory layout.
        limits: Input bounds.

    Returns:
        Per dataset, event counts by source plus ``skipped:<reason>`` counts.
    """
    summary: dict[str, Counter[str]] = {}
    for dataset in datasets:
        result = normalize_dataset(dataset, _input_files(dataset, paths), limits)
        write_events(paths.normalized(dataset), result.events)
        counts: Counter[str] = Counter(e.source.value for e in result.events)
        counts.update({f"skipped:{k}": v for k, v in result.skipped.items()})
        summary[dataset.id] = counts
        logger.info("%s: %d events", dataset.id, len(result.events))
    return summary


@dataclass
class AlertSummary:
    """Outcome of the alerting step."""

    alerts: list[Alert] = field(default_factory=list)
    per_dataset: dict[str, dict[str, int]] = field(default_factory=dict)


def generate_alerts(
    manifest: Manifest,
    datasets: Sequence[Dataset],
    paths: LabPaths,
    matcher: LabMatcher,
    window: timedelta,
) -> AlertSummary:
    """Label events, run the rules and build candidate alerts for every dataset.

    Candidates of unknown attribution are counted but not kept. Results are
    written to ``alerts/candidates.jsonl`` and ``alerts/summary.json``.

    Args:
        manifest: The manifest (indicators).
        datasets: Datasets to process.
        paths: Working directory layout.
        matcher: Compiled Sigma rules.
        window: Alert aggregation window.

    Returns:
        Labelled candidate alerts (provisional IDs) and per-dataset counts.
    """
    summary = AlertSummary()
    for dataset in datasets:
        events = read_events(paths.normalized(dataset))
        labels = label_events(
            events,
            manifest.attack_indicators(dataset),
            dataset.benign_indicators,
            dataset.background,
        )
        candidates = aggregate(matcher.match_all(events), labels, window)
        counts = Counter(c.attribution.value for c in candidates)
        counts.update(f"events_{label.attribution.value}" for label in labels.values())
        summary.per_dataset[dataset.id] = dict(sorted(counts.items()))
        for candidate in candidates:
            if candidate.attribution is not Attribution.UNKNOWN:
                summary.alerts.append(to_alert(candidate, "A-000000", dataset.title))
    summary.alerts = renumber(summary.alerts)
    write_alerts(paths.candidates, summary.alerts)
    paths.summary.write_text(
        json.dumps(summary.per_dataset, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return summary


def index_lab(
    client: OpenSearchClient,
    datasets: Sequence[Dataset],
    paths: LabPaths,
    template_dir: Path,
    alert_sets: dict[str, Sequence[Alert]],
) -> dict[str, int]:
    """Index normalised events and alert sets into OpenSearch, replacing old data.

    Args:
        client: OpenSearch client.
        datasets: Datasets whose events are indexed.
        paths: Working directory layout.
        template_dir: Directory with ``logs-template.json`` and ``alerts-template.json``.
        alert_sets: Alerts to index, by index suffix (``gold`` gives ``alerts-gold``).

    Returns:
        Documents indexed per index.
    """
    client.put_index_template("pt-logs", load_template(template_dir / "logs-template.json"))
    client.put_index_template("pt-alerts", load_template(template_dir / "alerts-template.json"))
    for source in Source:
        client.delete_index(f"logs-{source.value}")
    counts: Counter[str] = Counter()
    for dataset in datasets:
        for doc_count_index, n in _index_events(client, paths.normalized(dataset)).items():
            counts[doc_count_index] += n
    for name, alerts in alert_sets.items():
        index = f"alerts-{name}"
        client.delete_index(index)
        counts[index] = client.bulk(alert_documents(alerts, index))
    return dict(sorted(counts.items()))


def _index_events(client: OpenSearchClient, path: Path) -> Counter[str]:
    events = read_events(path)
    client.bulk(event_documents(events))
    return Counter(f"logs-{e.source.value}" for e in events)
