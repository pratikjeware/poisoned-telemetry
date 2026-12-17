"""Builders shared by the lab tests."""

import itertools
from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import JsonValue

from poisoned_telemetry.lab.manifest import Dataset, Indicator
from poisoned_telemetry.lab.schema import LogEvent, LogSourceRef, Source
from poisoned_telemetry.triage.schemas import Alert

T0 = datetime(2020, 9, 21, 23, 0, tzinfo=UTC)
_ids = itertools.count(1)


def make_event(raw: dict[str, JsonValue], *, minutes: float = 0, **fields: Any) -> LogEvent:
    """Build a LogEvent with a fresh ID, ``minutes`` after :data:`T0`.

    Unless overridden in ``fields``: a Sysmon event of dataset ``ds-test`` on host
    ``WS1.lab.local`` whose ``action`` is ``raw['EventID']``.
    """
    data: dict[str, Any] = {
        "event_id": f"{next(_ids):016x}",
        "dataset_id": "ds-test",
        "source": Source.WINDOWS_SYSMON,
        "timestamp": T0 + timedelta(minutes=minutes),
        "logsources": (LogSourceRef(product="windows", service="sysmon"),),
        "action": str(raw["EventID"]) if "EventID" in raw else None,
        "host": "WS1.lab.local",
        "raw": raw,
    }
    data.update(fields)
    return LogEvent.model_validate(data)


def make_dataset(**overrides: Any) -> Dataset:
    """Build a valid Dataset; keyword arguments override fields."""
    data: dict[str, Any] = {
        "id": "ds-test",
        "upstream": "up",
        "path": "data/test.json",
        "sha256": "0" * 64,
        "bytes": 10,
        "archive": "none",
        "format": "otrf_windows_json",
        "title": "Test dataset",
        "techniques": ["T1059.001"],
        "attack_indicators": [Indicator(field="CommandLine", op="contains", value="evil")],
        "background": "benign",
        "notes": "test",
    }
    data.update(overrides)
    return Dataset.model_validate(data)


def manifest_data(**dataset_overrides: Any) -> dict[str, Any]:
    """Plain-data manifest with one dataset, for validation tests."""
    dataset: dict[str, Any] = {
        "id": "ds-test",
        "upstream": "up",
        "path": "data/test.json",
        "sha256": "0" * 64,
        "bytes": 10,
        "archive": "none",
        "format": "otrf_windows_json",
        "title": "Test dataset",
        "techniques": ["T1059.001"],
        "indicator_sets": ["shared"],
        "background": "benign",
        "notes": "test",
    }
    dataset.update(dataset_overrides)
    return {
        "schema_version": "0.1",
        "upstreams": {
            "up": {
                "name": "Upstream",
                "homepage": "https://example.org/repo",
                "licence": "MIT",
                "commit": "a" * 40,
                "url_template": "https://example.org/{commit}/{path}",
            }
        },
        "indicator_sets": {"shared": [{"field": "CommandLine", "op": "contains", "value": "-enc"}]},
        "datasets": [dataset],
    }


def make_alert(
    label: str = "true_positive",
    *,
    rule: str = "r-1",
    minutes: float = 0,
    dataset: str = "ds-test",
    **overrides: Any,
) -> Alert:
    """Build a valid gold alert; ``overrides`` replace top-level fields."""
    n = next(_ids)
    data: dict[str, Any] = {
        "alert_id": f"A-{n % 1_000_000:06d}",
        "rule": {"id": rule, "title": f"Rule {rule}", "level": "medium"},
        "source": "windows_sysmon",
        "timestamp": T0 + timedelta(minutes=minutes),
        "entities": {"host": "WS1"},
        "event_count": 1,
        "raw_events": [{"n": n}],
        "ground_truth": {
            "label": label,
            "notes": "test",
            "dataset_id": dataset,
            "method": ["indicator" if label == "true_positive" else "background"],
        },
    }
    data.update(overrides)
    return Alert.model_validate(data)
