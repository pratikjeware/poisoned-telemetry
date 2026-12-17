import csv
import json
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from poisoned_telemetry.cli import app
from poisoned_telemetry.lab import cli as lab_cli
from poisoned_telemetry.lab.opensearch import OpenSearchClient
from tests.conftest import REPO_ROOT
from tests.lab.test_opensearch import Response, Session

runner = CliRunner()

RULE = """
title: Console Login
id: 1c1f0b8e-55a2-4b1f-9a39-7f2b8e3d4c01
status: test
level: medium
logsource: {product: aws, service: cloudtrail}
detection:
  sel: {eventName: ConsoleLogin}
  condition: sel
"""


@pytest.fixture
def lab(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A one-dataset lab whose extracted CloudTrail file is already in place."""
    records = [
        {
            "eventName": "ConsoleLogin",
            "eventTime": f"2021-01-01T00:0{i}:00Z",
            "sourceIPAddress": f"10.0.0.{i % 2}",
            "userIdentity": {"userName": "attacker" if i % 2 else "admin"},
        }
        for i in range(8)
    ]
    body = json.dumps({"Records": records}) + "\n"
    manifest = {
        "schema_version": "0.1",
        "upstreams": {
            "up": {
                "name": "U",
                "homepage": "https://e.org",
                "licence": "MIT",
                "commit": "c" * 40,
                "url_template": "https://e.org/{commit}/{path}",
            }
        },
        "datasets": [
            {
                "id": "ct-cli",
                "upstream": "up",
                "path": "x/ct.json",
                "sha256": "0" * 64,
                "bytes": len(body),
                "archive": "none",
                "format": "cloudtrail_json",
                "title": "CLI test",
                "techniques": ["T1078"],
                "attack_indicators": [
                    {"field": "userIdentity.userName", "op": "equals", "value": "attacker"}
                ],
                "benign_indicators": [
                    {"field": "userIdentity.userName", "op": "equals", "value": "admin"}
                ],
                "background": "unknown",
                "notes": "n",
            }
        ],
    }
    (tmp_path / "manifest.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")
    extracted = tmp_path / "data" / "extracted" / "ct-cli"
    extracted.mkdir(parents=True)
    (extracted / "ct.json").write_text(body, encoding="utf-8")
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "r.yml").write_text(RULE, encoding="utf-8")
    env = {
        "PT_MANIFEST_PATH": tmp_path / "manifest.yaml",
        "PT_LAB_DATA_DIR": tmp_path / "data",
        "PT_RULES_DIR": rules,
        "PT_PIPELINE_PATH": REPO_ROOT / "lab" / "alerting" / "pipeline.yml",
        "PT_OPENSEARCH_TEMPLATES_DIR": REPO_ROOT / "lab" / "opensearch",
        "PT_GOLD_PATH": tmp_path / "bench" / "gold.jsonl",
        "PT_GOLD_STATS_PATH": tmp_path / "docs" / "gold.md",
        "PT_GOLD_MIN_ALERTS": 4,
        "PT_GOLD_MAX_PER_RULE_LABEL": 3,
    }
    for key, value in env.items():
        monkeypatch.setenv(key, str(value))
    return tmp_path


def _run(*args: str) -> Any:
    return runner.invoke(app, ["lab", *args])


@pytest.mark.usefixtures("lab")
def test_normalize_alerts_and_too_small_gold() -> None:
    result = _run("normalize")
    assert result.exit_code == 0, result.output
    assert "OK: 8 events from 1 datasets" in result.stdout
    result = _run("alerts", "-d", "ct-cli")
    assert result.exit_code == 0, result.output
    assert "OK: 2 labelled candidate alerts (1 TP, 1 FP)" in result.stdout

    result = _run("gold")
    assert result.exit_code == 1  # only 2 alerts, minimum is 4
    assert "fewer than the required 4" in result.output


def test_gold_review_and_index(lab: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PT_ALERT_WINDOW_MINUTES", "1")  # one alert per event
    assert _run("normalize").exit_code == 0
    assert _run("alerts").exit_code == 0
    result = _run("gold")
    assert result.exit_code == 0, result.output
    assert "Wrote 6 gold alerts (3 TP, 3 FP)" in result.stdout
    assert (lab / "docs" / "gold.md").read_text().startswith("# Gold alert statistics")
    check = _run("gold", "--check")
    assert check.exit_code == 0, check.output
    assert "up to date (6 alerts)" in check.stdout
    (lab / "docs" / "gold.md").write_text("edited\n", encoding="utf-8")
    check = _run("gold", "--check")
    assert check.exit_code == 1
    assert "out of date" in check.output
    assert "gold.md" in check.output
    assert _run("gold").exit_code == 0

    sheet = lab / "review.csv"
    result = _run("review-sample", "--out", str(sheet), "--size", "4")
    assert result.exit_code == 0, result.output
    with sheet.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    for row in rows:
        row["reviewer_label"] = row["label"]
    with sheet.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    result = _run("review-summary", "--sheet", str(sheet))
    assert result.exit_code == 0, result.output
    assert "Reviewed 4, agreed 4 (100.0%); disagreements: none" in result.stdout
    second = sheet.with_name("second.csv")
    result = _run("review-sample", "--out", str(second), "--size", "4", "--seed", "7")
    assert result.exit_code == 0, result.output
    assert second.read_text(encoding="utf-8").startswith("alert_id,label,")

    session = Session([Response(200, {"errors": False})] * 30)

    class FakeRequestsSession:
        def __enter__(self) -> Session:
            return session

        def __exit__(self, *exc: object) -> None:
            return None

    monkeypatch.setattr("poisoned_telemetry.lab.cli.requests.Session", FakeRequestsSession)
    result = _run("index", "--no-candidates")
    assert result.exit_code == 0, result.output
    assert "alerts-gold\t6" in result.stdout
    assert "logs-aws_cloudtrail\t8" in result.stdout
    assert isinstance(OpenSearchClient("http://x", session), OpenSearchClient)


@pytest.mark.usefixtures("lab")
def test_build_runs_every_step(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    def fake_step(name: str) -> Any:
        def step(*args: object) -> int:
            calls.append(f"{name}:{len(args)}")
            return 0

        return step

    monkeypatch.setattr(lab_cli, "download_datasets", fake_step("download"))
    monkeypatch.setattr(lab_cli, "run_zeek_datasets", fake_step("zeek"))
    monkeypatch.setenv("PT_ALERT_WINDOW_MINUTES", "1")
    result = _run("build")
    assert result.exit_code == 0, result.output
    assert calls == ["download:5", "zeek:4"]
    assert "Wrote 6 gold alerts" in result.stdout
    assert _run("download").exit_code == 0
    assert _run("zeek").exit_code == 0


def test_errors_exit_one(lab: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    result = _run("alerts")
    assert result.exit_code == 1  # nothing normalised yet
    assert "lab normalize" in result.output
    result = _run("normalize", "-d", "nope")
    assert result.exit_code == 1
    assert "unknown dataset id" in result.output
    monkeypatch.setenv("PT_MANIFEST_PATH", str(lab / "missing.yaml"))
    assert _run("normalize").exit_code == 1
    assert _run("review-sample", "--out", str(lab / "x.csv")).exit_code == 1
