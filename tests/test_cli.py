import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from poisoned_telemetry import __version__
from poisoned_telemetry.cli import app
from tests.conftest import CATALOG_PATH, REFS_PATH, WriteYaml

runner = CliRunner()
PATHS = ["--catalog", str(CATALOG_PATH), "--refs", str(REFS_PATH)]


def test_no_args_shows_help() -> None:
    result = runner.invoke(app, [])
    assert "catalog" in result.output


def test_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert result.stdout.strip() == __version__


def test_validate_ok() -> None:
    result = runner.invoke(app, ["catalog", "validate", *PATHS])
    assert result.exit_code == 0, result.output
    assert result.stdout.startswith("OK: catalogue 0.1.0, 10 techniques")


def test_validate_uses_settings_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PT_CATALOG_PATH", str(CATALOG_PATH))
    monkeypatch.setenv("PT_FRAMEWORK_REFS_PATH", str(REFS_PATH))
    result = runner.invoke(app, ["catalog", "validate"])
    assert result.exit_code == 0, result.output


def test_validate_failure_exits_non_zero(
    write_yaml: WriteYaml, catalog_data: dict[str, Any]
) -> None:
    catalog_data["techniques"][0]["templates"][0]["text"] = "hidden\u200binstruction"
    path = write_yaml(catalog_data)
    result = runner.invoke(
        app, ["catalog", "validate", "--catalog", str(path), "--refs", str(REFS_PATH)]
    )
    assert result.exit_code == 1
    assert result.stdout == ""
    assert "invisible/control characters" in result.stderr


def test_json_logging(tmp_path: Path) -> None:
    missing = tmp_path / "missing.yaml"
    result = runner.invoke(
        app, ["--log-format", "json", "catalog", "validate", "--catalog", str(missing)]
    )
    assert result.exit_code == 1
    record = json.loads(result.stderr.strip().splitlines()[-1])
    assert record["level"] == "ERROR"
    assert "file not found" in record["message"]


def test_list() -> None:
    result = runner.invoke(app, ["catalog", "list", *PATHS])
    assert result.exit_code == 0
    lines = result.stdout.strip().splitlines()
    assert len(lines) == 10
    assert lines[0].split("\t") == ["T-INJ-01", "Direct instruction", "3"]


def test_docs_write_and_check(tmp_path: Path) -> None:
    out = tmp_path / "ref"
    stale = runner.invoke(app, ["catalog", "docs", *PATHS, "--out", str(out), "--check"])
    assert stale.exit_code == 1
    assert "out of date" in stale.stderr

    written = runner.invoke(app, ["catalog", "docs", *PATHS, "--out", str(out)])
    assert written.exit_code == 0
    assert written.stdout.startswith("Wrote 11 of 11")

    fresh = runner.invoke(app, ["catalog", "docs", *PATHS, "--out", str(out), "--check"])
    assert fresh.exit_code == 0
    assert "up to date" in fresh.stdout


def test_debug_logging_reports_counts() -> None:
    result = runner.invoke(
        app, ["--log-level", "DEBUG", "--log-format", "json", "catalog", "validate", *PATHS]
    )
    assert result.exit_code == 0
    records = [json.loads(line) for line in result.stderr.strip().splitlines()]
    validated = next(r for r in records if r["message"] == "catalogue validated")
    assert validated["techniques"] == 10


def test_invalid_log_level_is_rejected() -> None:
    result = runner.invoke(app, ["--log-level", "LOUD", "catalog", "list"])
    assert result.exit_code == 2


def test_invalid_environment_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PT_LOG_FORMAT", "xml")
    result = runner.invoke(app, ["catalog", "list", *PATHS])
    assert result.exit_code == 1
    assert "invalid configuration" in result.stderr
    assert "log_format" in result.stderr
