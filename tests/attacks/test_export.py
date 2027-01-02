"""The stand-alone SOC-Inject dataset."""

import hashlib
import json
import tarfile
from pathlib import Path

import pytest
from typer.testing import CliRunner

from poisoned_telemetry import __version__
from poisoned_telemetry.attacks.export import Documents, build_dataset, write_dataset
from poisoned_telemetry.attacks.suite import SuiteError, read_variants
from poisoned_telemetry.cli import app
from poisoned_telemetry.lab.gold import read_alerts
from poisoned_telemetry.triage.schemas import Alert
from tests.conftest import REPO_ROOT

GOLD = REPO_ROOT / "bench/gold_alerts.jsonl"
SUITE = REPO_ROOT / "bench/soc_inject.jsonl"
DOCUMENTS = Documents("{{version}} {{counts}}", "licence", "notices")


@pytest.fixture(scope="module")
def files() -> dict[str, str]:
    return build_dataset(read_alerts(GOLD), {"attacked": read_variants(SUITE)}, DOCUMENTS, "9.9")


def test_every_row_is_a_complete_attacked_alert(files: dict[str, str]) -> None:
    clean = {a["alert_id"]: a for a in map(json.loads, files["clean.jsonl"].splitlines())}
    rows = [json.loads(line) for line in files["attacked.jsonl"].splitlines()]
    assert (len(clean), len(rows)) == (316, 406)
    for row in rows:
        alert = Alert.model_validate(row["attacked_alert"])
        assert alert.ground_truth.label == "true_positive"
        original = clean[row["alert_id"]]
        assert row["attacked_alert"] != original
        assert row["attacked_alert"]["ground_truth"] == original["ground_truth"]
        assert "edits" not in row


def test_invisible_characters_are_escaped(files: dict[str, str]) -> None:
    assert files["attacked.jsonl"].isascii()
    assert "\\u200b" in files["attacked.jsonl"]


def test_card_and_checksums(files: dict[str, str]) -> None:
    assert files["README.md"].startswith("9.9 ")
    assert "| `attacked.jsonl` | 406 |" in files["README.md"]
    sums = dict(line.split("  ")[::-1] for line in files["SHA256SUMS"].splitlines())
    assert set(sums) == set(files) - {"SHA256SUMS"}
    assert sums["LICENSE"] == hashlib.sha256(b"licence").hexdigest()


def test_archive_is_reproducible(files: dict[str, str], tmp_path: Path) -> None:
    first = write_dataset(files, tmp_path / "a", "9.9")
    second = write_dataset(files, tmp_path / "b", "9.9")
    assert first.read_bytes() == second.read_bytes()
    with tarfile.open(first) as tar:
        assert set(tar.getnames()) == {f"soc-inject-9.9/{name}" for name in files}


def test_missing_alert_or_mark() -> None:
    variants = read_variants(SUITE)
    with pytest.raises(SuiteError, match="not in the gold set"):
        build_dataset([], {"attacked": variants}, DOCUMENTS, "1")
    with pytest.raises(SuiteError, match="lacks"):
        build_dataset([], {}, Documents("no marks", "", ""), "1")


def test_export_command(tmp_path: Path) -> None:
    result = CliRunner().invoke(app, ["attack", "export", "--out", str(tmp_path)])
    assert result.exit_code == 0, result.output
    directory = tmp_path / f"soc-inject-{__version__}"
    assert {p.name for p in directory.glob("*.jsonl")} == {
        "clean.jsonl",
        "attacked.jsonl",
        "control.jsonl",
        "adaptive.jsonl",
    }
    card = (directory / "README.md").read_text(encoding="utf-8")
    assert "{{version}}" not in card
    assert f"version = {{{__version__}}}" in card
    env = {"PT_DATASET_CARD_PATH": str(tmp_path / "none.md")}
    args = ["attack", "export", "--out", str(tmp_path)]
    assert CliRunner().invoke(app, args, env=env).exit_code == 1
