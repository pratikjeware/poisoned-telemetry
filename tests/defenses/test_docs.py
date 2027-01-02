import copy
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from poisoned_telemetry.cli import app
from poisoned_telemetry.defenses.catalog import load_descriptions
from poisoned_telemetry.defenses.fields import DefenseError
from poisoned_telemetry.defenses.registry import DefenseId
from tests.conftest import MAX_BYTES, REPO_ROOT, WriteYaml

runner = CliRunner()
DESCRIPTIONS = REPO_ROOT / "defenses/defenses.yaml"


def test_committed_pages_are_current() -> None:
    result = runner.invoke(app, ["defense", "docs", "--check"])
    assert result.exit_code == 0, result.output


def test_write_then_check_then_drift(tmp_path: Path) -> None:
    env = {"PT_DEFENSE_DOCS_DIR": str(tmp_path / "pages")}
    assert runner.invoke(app, ["defense", "docs", "--check"], env=env).exit_code == 1
    assert "Wrote 9 of 9" in runner.invoke(app, ["defense", "docs"], env=env).stdout
    page = tmp_path / "pages/d3.md"
    assert "Change advisory board" in page.read_text(encoding="utf-8")
    assert '"hidden_window"' in page.read_text(encoding="utf-8")
    page.write_text("changed", encoding="utf-8")
    assert runner.invoke(app, ["defense", "docs", "--check"], env=env).exit_code == 1


def test_docs_need_the_example(tmp_path: Path) -> None:
    (tmp_path / "suite.jsonl").write_text("", encoding="utf-8")
    env = {"PT_ATTACK_SUITE_PATH": str(tmp_path / "suite.jsonl")}
    assert runner.invoke(app, ["defense", "docs"], env=env).exit_code == 1


def _changed(change: str) -> dict[str, Any]:
    data: dict[str, Any] = copy.deepcopy(yaml.safe_load(DESCRIPTIONS.read_text(encoding="utf-8")))
    if change == "missing":
        del data["defenses"]["D4"]
    else:
        data["defenses"]["D4"]["atlas"] = ["AML.M9999"]
    return data


@pytest.mark.parametrize(
    ("change", "message"), [("missing", "no description of D4"), ("atlas", "unverified ATLAS")]
)
def test_invalid_descriptions(write_yaml: WriteYaml, change: str, message: str) -> None:
    with pytest.raises(DefenseError, match=message):
        load_descriptions(write_yaml(_changed(change)), MAX_BYTES)


def test_descriptions_cover_every_defense(tmp_path: Path) -> None:
    assert set(load_descriptions(DESCRIPTIONS, MAX_BYTES).defenses) == set(DefenseId)
    with pytest.raises(DefenseError):
        load_descriptions(tmp_path / "none.yaml", MAX_BYTES)
